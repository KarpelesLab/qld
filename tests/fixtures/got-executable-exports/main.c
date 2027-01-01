#include <stdio.h>
extern int qld_public_data, qld_hidden_data, qld_local_data;
extern int qld_public_fn(void);
int (*volatile call_fn)(void);
int main(void) {
    call_fn = qld_public_fn;
    printf("%d\n", call_fn() + qld_public_data + qld_hidden_data + qld_local_data);
    return 0;
}
