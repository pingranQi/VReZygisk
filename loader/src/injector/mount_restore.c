#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mount.h>
#include <unistd.h>
#include "logging.h"
#include "module.h"
#include "mount_restore.h"
#define MODULE_TARGET "/data/adb/modules"
#define MODULE_ROOT "/adb/modules"
#define MAX_TARGETS 512
struct mount_target { unsigned long id; char root[PATH_MAX]; char target[PATH_MAX]; char source[PATH_MAX]; };
struct mount_list { struct mount_target *v; size_t n, cap; };
static bool prefix_path(const char *s,const char *p) {
  size_t n=strlen(p); return strlen(s)>=n&&!strncmp(s,p,n)&&(s[n]=='\0'||s[n]=='/');
}
static void decode_octal(char *s) {
  char *r=s,*w=s;
  while(*r) {
    if(r[0]=='\\'&&r[1]>='0'&&r[1]<='7'&&r[2]>='0'&&r[2]<='7'&&r[3]>='0'&&r[3]<='7') {
      *w++=(char)(((r[1]-'0')<<6)|((r[2]-'0')<<3)|(r[3]-'0')); r+=4;
    } else *w++=*r++;
  }
  *w='\0';
}
static const char *root_name(uint32_t f) {
  if(f&PROCESS_ROOT_IS_APATCH)return "APatch";
  if(f&PROCESS_ROOT_IS_KSU)return "KSU";
  if(f&PROCESS_ROOT_IS_MAGISK)return "magisk";
  return NULL;
}
static bool append(struct mount_list *l,const struct mount_target *t) {
  if(l->n==MAX_TARGETS){LOGE("mount restore: candidate limit reached");return false;}
  if(l->n==l->cap) {
    size_t cap=l->cap?l->cap*2:16;if(cap>MAX_TARGETS)cap=MAX_TARGETS;
    struct mount_target *p=realloc(l->v,cap*sizeof(*p));
    if(!p){PLOGE("mount restore: allocate candidates");return false;}
    l->v=p;l->cap=cap;
  }
  l->v[l->n++]=*t;return true;
}
static bool parse_line(char *line,struct mount_target *t) {
  char *sep=strstr(line," - ");if(!sep)return false;*sep='\0';
  char *save=NULL;char *id=strtok_r(line," \t\r\n",&save);
  (void)strtok_r(NULL," \t\r\n",&save);(void)strtok_r(NULL," \t\r\n",&save);
  char *root=strtok_r(NULL," \t\r\n",&save);
  char *target=strtok_r(NULL," \t\r\n",&save);
  if(!id||!root||!target)return false;
  errno=0;char *end=NULL;t->id=strtoul(id,&end,10);
  if(errno||end==id||*end)return false;
  char *right=NULL;
  if(!strtok_r(sep+3," \t\r\n",&right))return false;
  char *source=strtok_r(NULL," \t\r\n",&right);if(!source)return false;
  if(strlen(root)>=sizeof(t->root)||strlen(target)>=sizeof(t->target)||strlen(source)>=sizeof(t->source))return false;
  strcpy(t->root,root);strcpy(t->target,target);strcpy(t->source,source);
  decode_octal(t->root);decode_octal(t->target);decode_octal(t->source);return true;
}
static bool selected(const struct mount_target *t,const char *root,const char *loop) {
  if(prefix_path(t->root,MODULE_ROOT)||prefix_path(t->target,MODULE_TARGET))return true;
  if(!strcmp(t->source,root)||(!strcmp(root,"APatch")&&!strcmp(t->source,"kpatch")))return true;
  return loop&&!strcmp(t->source,loop);
}
static bool blocked_product(const struct mount_list *l,uint32_t flags) {
  bool magisk=(flags&PROCESS_ROOT_IS_MAGISK)!=0;
  for(size_t i=0;i<l->n;i++) {
    const char *p=l->v[i].target;
    if(!prefix_path(p,"/product")||prefix_path(p,"/product/bin"))continue;
    if(!magisk&&strcmp(p,"/product"))continue;
    LOGW("mount restore: refusing unsafe /product mount %s",p);return true;
  }
  return false;
}
static int by_id_desc(const void *a,const void *b) {
  const struct mount_target *x=a,*y=b;return x->id<y->id?1:x->id>y->id?-1:0;
}
static bool collect(uint32_t flags,struct mount_list *l) {
  const char *root=root_name(flags);
  if(!root){LOGW("mount restore: unknown root implementation; no changes");return false;}
  FILE *fp=fopen("/proc/self/mountinfo","r");
  if(!fp){PLOGE("mount restore: open mountinfo");return false;}
  char *line=NULL;size_t size=0;char loop[PATH_MAX]={0};bool ok=true;
  while(getline(&line,&size,fp)!=-1) {
    char *sep=strstr(line," - ");if(!sep)continue;*sep='\0';
    char *save=NULL;
    (void)strtok_r(line," \t\r\n",&save);(void)strtok_r(NULL," \t\r\n",&save);
    (void)strtok_r(NULL," \t\r\n",&save);(void)strtok_r(NULL," \t\r\n",&save);
    char *target=strtok_r(NULL," \t\r\n",&save);
    if(!target||strcmp(target,MODULE_TARGET))continue;
    char *right=NULL;(void)strtok_r(sep+3," \t\r\n",&right);
    char *source=strtok_r(NULL," \t\r\n",&right);
    if(source&&!strncmp(source,"/dev/block/loop",15)&&strlen(source)<sizeof(loop)){strcpy(loop,source);decode_octal(loop);}
    break;
  }
  rewind(fp);clearerr(fp);
  while(getline(&line,&size,fp)!=-1) {
    struct mount_target t={0};
    if(parse_line(line,&t)&&selected(&t,root,loop[0]?loop:NULL)&&!append(l,&t)){ok=false;break;}
  }
  if(ferror(fp)){PLOGE("mount restore: read mountinfo");ok=false;}
  free(line);fclose(fp);return ok;
}
bool restore_root_mounts(uint32_t flags) {
  struct mount_list l={0};
  if(!collect(flags,&l)){free(l.v);return false;}
  if(!l.n){LOGV("mount restore: no matching mounts");free(l.v);return true;}
  if(blocked_product(&l,flags)){free(l.v);return false;}
  /* Isolate before detach: never modify zygote or peer mount namespaces. */
  if(unshare(CLONE_NEWNS)==-1){PLOGE("mount restore: unshare; mounts unchanged");free(l.v);return false;}
  if(mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)==-1){PLOGE("mount restore: private propagation; mounts unchanged");free(l.v);return false;}
  qsort(l.v,l.n,sizeof(l.v[0]),by_id_desc);
  size_t done=0;bool ok=true;
  for(size_t i=0;i<l.n;i++) {
    if(umount2(l.v[i].target,MNT_DETACH)==0){done++;LOGD("mount restore: detached %s id=%lu",l.v[i].target,l.v[i].id);}
    else{LOGW("mount restore: detach %s id=%lu failed: %d (%s)",l.v[i].target,l.v[i].id,errno,strerror(errno));ok=false;}
  }
  LOGI("mount restore: detached %zu/%zu mounts in private namespace",done,l.n);
  free(l.v);return ok;
}
