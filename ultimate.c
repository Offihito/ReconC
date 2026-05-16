#include <stdio.h>
#include <stdlib.h>
#include <time.h>

char username[50] = "";
int base_score = 100;

int calculate_score(int multiplier, int bonus) {
    return multiplier * bonus + base_score;
}

int main() {
    printf("Adınızı giriniz: ");
    fgets(username, 50, stdin);

    srand(time(NULL));
    int magic = rand() % 50 + 1;

    int i = 0;
    int loop_bonus = 0;
    while (i < 5) {
        loop_bonus = loop_bonus + 10;
        i = i + 1;
    }

    if (magic > 25) {
        printf("Şanslısın! Bonus puan kazandın.\n");
        loop_bonus = loop_bonus + 50;
    } else {
        printf("Sıradan bir gün...\n");
        loop_bonus = loop_bonus - 10;
    }

    int final_score = calculate_score(magic, loop_bonus);

    printf("Sayın %s, şans puanınız: %d\n", username, final_score);

    return 0;
}
