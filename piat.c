#include <stdio.h>
#include <stdlib.h>
#include <time.h>

int main() {
  // Rastgele sayı üreteciyi zamana göre seed'le
  srand(time(NULL));

  // 1 ile 100 arasında rastgele sayı üret
  int rastgele = rand() % 100 + 1;

  printf("Tutulan rastgele sayı: %d\n", rastgele);

  return 0;
}