/* System V AMD64: rdi = pointer, rsi = byte length, eax = IHL in bytes or 0.
   Build with -DENTRY=packet_header to link the same entry point into the VPN. */
#ifndef ENTRY
#define ENTRY packet_asm
#endif
.intel_syntax noprefix
.text
.globl ENTRY
.type ENTRY, @function
ENTRY:
.Lheader:
    cmp rsi, 20
    jb .Ldrop
    cmp rsi, 1500
    ja .Ldrop
    movzx eax, BYTE PTR [rdi]
    mov edx, eax
    shr edx, 4
    cmp edx, 4
    jne .Ldrop
    and eax, 15
    shl eax, 2
    cmp eax, 20
    jb .Ldrop
    cmp rax, rsi
    ja .Ldrop
    movzx edx, WORD PTR [rdi+2]
    rol dx, 8
    cmp edx, esi
    jne .Ldrop
    /* Sum little-endian 16-bit words. Byte-swapping the final one's-complement
       sum leaves the all-ones acceptance condition unchanged (RFC 1071). */
    xor edx, edx
    xor ecx, ecx
.Lsum:
    movzx esi, WORD PTR [rdi+rcx]
    add edx, esi
    add ecx, 2
    cmp ecx, eax
    jb .Lsum
    mov ecx, edx
    shr ecx, 16
    add dx, cx
    adc dx, 0
    cmp dx, -1
    jne .Ldrop
    ret
.Ldrop:
    xor eax, eax
    ret
.size ENTRY, .-ENTRY

/* The local header routine only clobbers rax, rcx, rdx and rsi. */
#ifndef POLICY
#define POLICY packet_allowed_asm
#endif
.globl POLICY
.type POLICY, @function
POLICY:
    mov r8d, edx
    mov r9d, ecx
    sub rsp, 8
    call .Lheader
    add rsp, 8
    test eax, eax
    jz .Lpolicy_ret
    xor eax, eax
    cmp DWORD PTR [rdi+12], r8d
    jne .Lpolicy_ret
    cmp DWORD PTR [rdi+16], r9d
    sete al
.Lpolicy_ret:
    ret
.size POLICY, .-POLICY
.section .note.GNU-stack,"",@progbits

/* rdi: {top, seen}; rsi: authenticated sequence number. */
.text
.globl replay_accept
.type replay_accept, @function
replay_accept:
    xor eax, eax
    test rsi, rsi
    je .Lreturn
    mov rcx, [rdi]
    cmp rsi, rcx
    ja .Ladvance
    sub rcx, rsi
    cmp rcx, 64
    jae .Lreturn
    mov rdx, [rdi+8]
    bts rdx, rcx
    jc .Lreturn
    jmp .Lcommit
.Ladvance:
    mov rcx, rsi
    sub rcx, [rdi]
    mov [rdi], rsi
    xor edx, edx
    cmp rcx, 64
    jae .Lnewest
    mov rdx, [rdi+8]
    shl rdx, cl
.Lnewest:
    or rdx, 1
.Lcommit:
    mov [rdi+8], rdx
    mov eax, 1
.Lreturn:
    ret
.size replay_accept, .-replay_accept
