#include <stdio.h>

void print_hello();
int add(int a, int b);

int main() {
    print_hello();
    int result = add(5, 3);
    printf("Result: %d\n", result);
    return 0;
}