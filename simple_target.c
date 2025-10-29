#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    printf("simple_target - hello. argc=%d\n", argc);
    void *p = malloc(64);
    printf("simple_target - malloc(64) returned %p\n", p);
    for (int i = 0; i < 8; ++i) ((unsigned char*)p)[i] = (unsigned char)i;
    printf("simple_target - wrote to allocated memory, now exiting.\n");
    free(p);
    return 0;
}
