// gcc -no-pie -fno-stack-protector -z execstack -o binary binary.c
#pragma GCC diagnostic ignored "-Wimplicit-function-declaration"
#include <string.h>

__attribute__((noinline, section("section"))) void print_data(char data[])
{
    // Position independent echo
    __asm__("mov $1, %rax\n\t"
            "mov %rdi, %rsi\n\t"
            "mov $1, %rdi\n\t"
            "mov $1000, %rdx\n\t"
            "syscall");
}

int main(int argc, char *argv[])
{
    extern char __start_section[];
    extern char __stop_section[];

    char code[1000] = {0};
    char unused[1000] = {0};
    char data[1000] = {0};

    // Write `print_data` assembly into code
    size_t func_size = __stop_section - __start_section;
    memcpy(code, __start_section, func_size);

    gets(data); // Read data

    int (*entrypoint)(char[]) = (int (*)(char[]))(code);
    entrypoint(data);

    return 0;
}
