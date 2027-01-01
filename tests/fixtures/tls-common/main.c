#include <pthread.h>
#include <stdio.h>

extern __thread int counter, calls;
extern int total;
int bump(void);

static void *worker(void *unused) {
    (void)unused;
    int value = bump();
    printf("worker %d %d %d\n", value, counter, calls);
    return 0;
}

int main(void) {
    if (bump() != 2)
        return 1;
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, 0) || pthread_join(thread, 0))
        return 2;
    int value = bump();
    printf("main %d %d %d total %d\n", value, counter, calls, total);
    return 0;
}
