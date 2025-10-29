#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

int main(int argc, char **argv) {
    printf("ten_lib: started\n");

    time_t t = time(NULL);
    printf("time: %ld\n", (long)t);

    struct tm *tm = localtime(&t);
    printf("localtime: %d-%d-%d\n", tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday);

    FILE *f = fopen("/etc/hosts", "r");
    if (f) {
        char buf[128];
        if (fgets(buf, sizeof(buf), f)) printf("/etc/hosts line: %.60s\n", buf);
        fclose(f);
    } else {
        printf("could not open /etc/hosts: %s\n", strerror(errno));
    }

    char cwd[256];
    if (getcwd(cwd, sizeof(cwd))) printf("cwd: %s\n", cwd);

    double d = sqrt(2.0);
    printf("sqrt(2) = %f\n", d);

    char s[100];
    snprintf(s, sizeof(s), "args=%d", argc);
    printf("snprintf -> %s\n", s);

    void *p = malloc(1024);
    if (!p) { perror("malloc"); }
    else {
        memset(p, 0xAA, 1024);
        free(p);
    }

    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd >= 0) {
        char r[64];
        ssize_t n = read(fd, r, sizeof(r)-1);
        if (n > 0) {
            r[n] = 0;
            printf("/proc/self/stat head: %.40s\n", r);
        }
        close(fd);
    }

    char *home = getenv("HOME");
    if (home) printf("HOME=%s\n", home);

    sleep(0); 

    printf("ten_lib: finished\n");
    return 0;
}
