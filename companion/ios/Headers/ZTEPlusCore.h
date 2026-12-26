#ifndef ZTEPLUS_CORE_H
#define ZTEPLUS_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*zteplus_activity_cb)(int busy, const char *summary);

void zteplus_ios_set_activity_callback(zteplus_activity_cb cb);
int zteplus_ios_start(const char *workDir, const char *profileDir, const char *version, char **errOut);
char *zteplus_ios_url(void);
char *zteplus_ios_base_url(void);
char *zteplus_ios_token(void);
char *zteplus_ios_work_dir(void);
int zteplus_ios_is_alive(void);
int zteplus_ios_is_busy(void);
void zteplus_ios_stop(void);
void zteplus_ios_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif /* ZTEPLUS_CORE_H */
