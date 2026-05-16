#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 1. Complex Data Structures (Confuses Type Recovery)
typedef union {
  struct {
    uint32_t a : 3;
    uint32_t b : 11;
    uint32_t c : 18;
  } bits;
  uint32_t raw;
  float f_val;
  uint8_t bytes[4];
} DecompCruft;

// 2. Opaque Predicates (Logic that is always true but looks complex to a
// decompiler)
#define ALWAYS_TRUE ((x * x + x) % 2 == 0)

// 3. Indirect Function Table (Confuses Call Graph)
typedef void (*vfunc)(DecompCruft *);
void handler_0(DecompCruft *d) { d->raw ^= 0xdeadbeef; }
void handler_1(DecompCruft *d) { d->f_val += 1.5f; }
void handler_2(DecompCruft *d) { d->bytes[0] = d->bytes[3]; }
vfunc table[] = {handler_0, handler_1, handler_2};

// 4. The "Monster" Function
void stress_test(int x, uint8_t *data, size_t len) {
  DecompCruft state;
  state.raw = (uint32_t)x;

  // CONTROL FLOW FLATTENING: A giant state machine that hides the real logic
  int next_state = (x % 3);
  while (next_state != -1) {
    switch (next_state) {
    case 0:
      if (ALWAYS_TRUE) {
        table[0](&state);
        next_state = (state.bits.a > 2) ? 1 : 4;
      } else {
        // Dead code that the decompiler might try to recover
        printf("This never runs\n");
        next_state = -1;
      }
      break;

    case 1:
      // DUFF'S DEVICE (Overlapping Switch and Loop - extremely hard to
      // decompile)
      {
        size_t n = (len + 7) / 8;
        switch (len % 8) {
        case 0:
          do {
            state.bytes[1] ^= *data++;
          case 7:
            state.bytes[1] ^= *data++;
          case 6:
            state.bytes[1] ^= *data++;
          case 5:
            state.bytes[1] ^= *data++;
          case 4:
            state.bytes[1] ^= *data++;
          case 3:
            state.bytes[1] ^= *data++;
          case 2:
            state.bytes[1] ^= *data++;
          case 1:
            state.bytes[1] ^= *data++;
          } while (--n > 0);
        }
      }
      next_state = 2;
      break;

    case 2:
      table[next_state % 3](&state);
      if (state.f_val > 100.0f)
        next_state = -1;
      else
        next_state = 3;
      break;

    case 3:
      // Arithmetic Obfuscation
      state.raw = (state.raw << 5) | (state.raw >> 27);
      state.raw += 0xfaceb00c;
      next_state = 0;
      break;

    case 4:
      // Recursive-looking exit
      if (x > 0)
        stress_test(x - 1, data, len / 2);
      next_state = -1;
      break;

    default:
      next_state = -1;
      break;
    }
  }
  printf("Result: %u\n", state.raw);
}

int main(int argc, char **argv) {
  if (argc < 2)
    return 1;
  uint8_t buffer[64] = {0};
  stress_test(atoi(argv[1]), buffer, 64);
  return 0;
}