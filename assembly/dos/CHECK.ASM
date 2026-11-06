; TASM, 8086, small model. CHECK < SAMPLE.PKT
; Read a raw IPv4 datagram (up to MTU + 1) from redirected stdin.
.model small
.stack 100h
.data
buf db 1501 dup (?)
good db 'ACCEPT',13,10,'$'
bad db 'DROP',13,10,'$'
.code
main proc
    mov ax,@data
    mov ds,ax
    xor bx,bx
    mov ah,3fh
    mov cx,1501
    lea dx,buf
    int 21h
    jc rejected
    mov cx,ax
    lea si,buf
    call inspect
    or ax,ax
    jz rejected
    lea dx,good
    mov ah,9
    int 21h
    mov ax,4c00h
    int 21h
rejected:
    lea dx,bad
    mov ah,9
    int 21h
    mov ax,4c01h
    int 21h
main endp

; DS:SI buffer, CX available bytes. AX returns header length or zero.
inspect proc near
    cmp cx,20
    jb invalid
    cmp cx,1500
    ja invalid
    mov al,[si]
    mov ah,al
    and ah,0f0h
    cmp ah,40h
    jne invalid
    and ax,000fh
    shl ax,1
    shl ax,1
    cmp ax,20
    jb invalid
    cmp ax,cx
    ja invalid
    mov dx,[si+2]
    xchg dh,dl
    cmp dx,cx
    jne invalid
    mov cx,ax
    shr cx,1
    xor dx,dx
next_word:
    add dx,[si]
    adc dx,0
    add si,2
    loop next_word
    cmp dx,0ffffh
    jne invalid
    ret
invalid:
    xor ax,ax
    ret
inspect endp
end main
