extern __thread int counter;
extern int total;
__thread int step = 2;
__thread int calls;

int bump(void) {
    ++calls;
    ++total;
    return counter += step;
}
