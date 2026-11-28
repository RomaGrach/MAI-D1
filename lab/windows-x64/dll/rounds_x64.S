/* Windows x64: RCX points to eight 64-bit state words. */
.intel_syntax noprefix
.text
.globl mai_rounds

.macro MIX first, second, rotation
    mov rax, [rcx + 8 * \first]
    mov rdx, [rcx + 8 * \second]
    add rax, rdx
    xor rdx, rax
    rol rdx, \rotation
    mov [rcx + 8 * \first], rax
    mov [rcx + 8 * \second], rdx
.endm

mai_rounds:
    mov r10d, 12
    movabs r11, 0x9e3779b97f4a7c15
.Lround:
    xor [rcx + 56], r11

    MIX 0, 1, 17
    MIX 2, 3, 17
    MIX 4, 5, 17
    MIX 6, 7, 17

    MIX 0, 2, 31
    MIX 1, 3, 31
    MIX 4, 6, 31
    MIX 5, 7, 31

    MIX 0, 4, 47
    MIX 1, 5, 47
    MIX 2, 6, 47
    MIX 3, 7, 47

    inc r11
    dec r10d
    jnz .Lround
    ret
