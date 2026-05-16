#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct Player {
    int id;
    char name[16];
    float health;
    int score;
};

void print_player(struct Player *p) {
    printf("Player %d: %s (HP: %.1f, Score: %d)\n", p->id, p->name, p->health, p->score);
}

int main() {
    struct Player *p = (struct Player *)malloc(sizeof(struct Player));
    if (!p) return 1;

    p->id = 1;
    strcpy(p->name, "Antigravity");
    p->health = 100.0f;
    p->score = 500;

    print_player(p);
    free(p);
    return 0;
}
