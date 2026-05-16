#include <stdio.h>

void test_switch(int x) {
    switch (x) {
        case 0: puts("zero"); break;
        case 1: puts("one"); break;
        case 2: puts("two"); break;
        case 3: puts("three"); break;
        case 4: puts("four"); break;
        case 5: puts("five"); break;
        case 6: puts("six"); break;
        case 7: puts("seven"); break;
        case 8: puts("eight"); break;
        default: puts("other"); break;
    }
}

int main() {
    test_switch(1);
    test_switch(5);
    test_switch(9);
    return 0;
}
