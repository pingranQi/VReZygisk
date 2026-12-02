#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <mntent.h>
#include <sys/mount.h>
#include "logging.h"
#include "unmount.h"

#define FIELD_MAX 4096
#define TYPE_MAX 128
#define MODULE_TARGET "/data/adb/modules"
#define MODULE_ROOT "/adb/modules"
#define PRODUCT_MOUNT "/product"
#define LOOP_PREFIX "/dev/block/loop"

struct mount_entry { unsigned int id; char *root, *target, *source; };
struct mount_table { struct mount_entry *items; size_t count, capacity; };

static void table_free(struct mount_table *t) {
  for (size_t i=0;i<t->count;i++) { free(t->items[i].root); free(t->items[i].target); free(t->items[i].source); }
  free(t->items); memset(t,0,sizeof(*t));
}
static bool reserve(struct mount_table *t,size_t n) {
  if(n<=t->capacity)return true;
  if(n>SIZE_MAX/sizeof(*t->items))return false;
  size_t cap=t->capacity?t->capacity*2:16; if(cap<n)cap=n;
  if(cap>SIZE_MAX/sizeof(*t->items))return false;
  void *p=realloc(t->items,cap*sizeof(*t->items)); if(!p)return false;
  t->items=p;t->capacity=cap;return true;
}
static void decode_field(char *s) {
  char *r=s,*w=s;
  while(*r) {
    if(r[0]=='\\'&&r[1]>='0'&&r[1]<='7'&&r[2]>='0'&&r[2]<='7'&&r[3]>='0'&&r[3]<='7') {
      *w++=(char)(((r[1]-'0')<<6)|((r[2]-'0')<<3)|(r[3]-'0'));r+=4;
    } else *w++=*r++;
  }
  *w='\0';
}
static bool parse_line(char *line,struct mount_entry *out) {
  char *sep=strstr(line," - "); if(!sep)return false;*sep='\0';
  char root[FIELD_MAX]={0},target[FIELD_MAX]={0},source[FIELD_MAX]={0},type[TYPE_MAX]={0};
  unsigned int id=0;
  if(sscanf(line,"%u %*u %*u:%*u %4095s %4095s",&id,root,target)!=3 ||
     sscanf(sep+3,"%127s %4095s",type,source)!=2)return false;
  if(strlen(root)==FIELD_MAX-1||strlen(target)==FIELD_MAX-1||strlen(source)==FIELD_MAX-1)return false;
  decode_field(root);decode_field(target);decode_field(source);
  out->id=id;out->root=strdup(root);out->target=strdup(target);out->source=strdup(source);
  if(!out->root||!out->target||!out->source) {
    free(out->root);free(out->target);free(out->source);memset(out,0,sizeof(*out));return false;
  }
  return true;
}
static bool read_mountinfo(struct mount_table *t) {
  FILE *f=fopen("/proc/self/mountinfo","re");if(!f){PLOGE("open mountinfo");return false;}
  char *line=NULL;size_t cap=0;bool ok=true;
  while(getline(&line,&cap,f)>=0) {
    char *nl=strchr(line,'\n');if(nl)*nl='\0';
    if(!reserve(t,t->count+1)){LOGE("mount restore: allocation failed");ok=false;break;}
    struct mount_entry e={0};
    if(!parse_line(line,&e)){LOGE("mount restore: malformed mountinfo entry");ok=false;break;}
    t->items[t->count++]=e;
  }
  if(ferror(f)){PLOGE("read mountinfo");ok=false;}
  free(line);fclose(f);return ok&&t->count>0;
}
static bool under(const char *path,const char *prefix) {
  size_t n=strlen(prefix);return strncmp(path,prefix,n)==0&&(path[n]=='\0'||path[n]=='/');
}
static bool root_source(const char *s) {
  return !strcmp(s,"KSU")||!strcmp(s,"APatch")||!strcmp(s,"kpatch")||!strcmp(s,"magisk");
}
static bool loop_source(const char *s) { return strncmp(s,LOOP_PREFIX,sizeof(LOOP_PREFIX)-1)==0; }
static int by_id_desc(const void *a,const void *b) {
  const struct mount_entry *x=a,*y=b;return (x->id<y->id)-(x->id>y->id);
}
bool revert_root_traces_here(void) {
  struct mount_table t={0};if(!read_mountinfo(&t)){table_free(&t);return false;}
  const char *loop=NULL;
  for(size_t i=0;i<t.count;i++)
    if(!strcmp(t.items[i].target,MODULE_TARGET)&&loop_source(t.items[i].source)){loop=t.items[i].source;break;}
  size_t traces=0;bool product=false;
  for(size_t i=0;i<t.count;i++) {
    struct mount_entry *e=&t.items[i];
    bool selected=under(e->root,MODULE_ROOT)||under(e->target,MODULE_TARGET)||
      (loop&&strcmp(e->source,loop)==0)||root_source(e->source);
    if(selected){traces++;if(!strcmp(e->target,PRODUCT_MOUNT))product=true;}
  }
  if(product){LOGW("mount restore: refusing to detach selected /product mount");table_free(&t);return false;}
  if(!traces){LOGV("mount restore: no root/module traces");table_free(&t);return true;}
  qsort(t.items,t.count,sizeof(*t.items),by_id_desc);
  bool complete=true;
  for(size_t i=0;i<t.count;i++) {
    struct mount_entry *e=&t.items[i];
    bool selected=under(e->root,MODULE_ROOT)||under(e->target,MODULE_TARGET)||
      (loop&&strcmp(e->source,loop)==0)||root_source(e->source);
    if(!selected)continue;
    if(umount2(e->target,MNT_DETACH)==0)LOGD("mount restore: detached %s id=%u",e->target,e->id);
    else {LOGW("mount restore: detach %s id=%u failed: %s",e->target,e->id,strerror(errno));complete=false;}
  }
  table_free(&t);return complete;
}
bool refresh_mount_line(void) {
  FILE *f=setmntent("/proc/self/mounts","r");if(!f){PLOGE("open /proc/self/mounts");return false;}
  size_t n=0;while(getmntent(f)!=NULL)n++;endmntent(f);
  if(!n){LOGE("mount restore: empty /proc/self/mounts");return false;}return true;
}
