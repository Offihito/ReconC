TARGET = multi_test
SOURCES = main.c utils.c
OBJS = $(SOURCES:.c=.o)

all: $(TARGET)

$(TARGET): $(SOURCES)
	gcc -g -o $(TARGET) $(SOURCES)

clean:
	rm -f $(TARGET) $(OBJS)
