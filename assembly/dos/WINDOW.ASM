; USE16 DOS executable, .386 integer instructions. Input: big-endian u32 records.
; One ACCEPT or DROP line per sequence. Truncated final record exits with status 2.
.model small
.386
.stack 100h
.data
top dd 0
lowbits dd 0
highbits dd 0
seqbuf db 4 dup (?)
ok db 'ACCEPT',13,10,'$'
bad db 'DROP',13,10,'$'
.code
main proc
    mov ax,@data
    mov ds,ax
readnext:
    mov ah,3fh
    xor bx,bx
    mov cx,4
    lea dx,seqbuf
    int 21h
    jc ioerror
    test ax,ax
    jz finished
    cmp ax,4
    jne ioerror
    xor eax,eax
    lea si,seqbuf
    mov cx,4
assemble_seq:
    shl eax,8
    mov al,[si]
    inc si
    loop assemble_seq
    call admit
    lea dx,bad
    jnc show
    lea dx,ok
show:
    mov ah,9
    int 21h
    jmp readnext
finished:
    mov ax,4c00h
    int 21h
ioerror:
    mov ax,4c02h
    int 21h
main endp

; EAX sequence. Carry flag indicates acceptance.
admit proc near
    test eax,eax
    jz deny
    mov ecx,top
    cmp eax,ecx
    ja newer
    sub ecx,eax
    cmp ecx,64
    jae deny
    cmp ecx,32
    jae upper
    bts lowbits,ecx
    jc deny
    jmp allow
upper:
    sub ecx,32
    bts highbits,ecx
    jc deny
    jmp allow
newer:
    mov edx,eax
    sub edx,ecx
    mov top,eax
    cmp edx,64
    jae fresh
    mov ecx,edx
    mov eax,lowbits
    cmp ecx,32
    jae over_word
    mov edx,highbits
    shld edx,eax,cl
    shl eax,cl
    jmp setbits
over_word:
    sub ecx,32
    shl eax,cl
    mov edx,eax
    xor eax,eax
    jmp setbits
fresh:
    xor edx,edx
    xor eax,eax
setbits:
    or eax,1
    mov lowbits,eax
    mov highbits,edx
allow:
    stc
    ret
deny:
    clc
    ret
admit endp
end main
