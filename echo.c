#include <stdio.h>

char yourword[30] = "";

int main() {

  printf("Print 1 Argument:");
  fgets(yourword, 30, stdin);
  printf("%s", yourword);
  return 0;
}