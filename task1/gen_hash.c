#define _GNU_SOURCE
#include <stdio.h>
#include <crypt.h>
int main(int argc, char**argv){
    if(argc!=3){fprintf(stderr,"usage: gen_hash user pass\n");return 1;}
    struct crypt_data cd; cd.initialized=0;
    char *h = crypt_r(argv[2], "$6$testsalt123$", &cd);
    printf("%s:%s\n", argv[1], h);
    return 0;
}
