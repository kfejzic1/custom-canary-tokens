#include <stdio.h>

int main(void) {
    int a = 5;
    int b = 7;
    int sum = a + b;

    FILE *f = fopen("credentials.txt", "w");
    if (!f) {
        perror("fopen");
        return 1;
    }

    fprintf(f, "Credentials fetched:\nadmin:$xhysIks345!@\nuser:l33tP@ssw0rd\n");
    fclose(f);

    return 0;
}