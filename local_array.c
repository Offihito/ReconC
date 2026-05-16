#include <stdio.h>

void greet() {
    char buffer[32];
    printf("Enter name: ");
    fgets(buffer, 32, stdin);
    printf("Hello, %s", buffer);
}

int main() {
    greet();
    return 0;
}
