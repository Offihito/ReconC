all:
	gcc -g -o multi_test main.c utils.c

clean:
	rm -f multi_test
