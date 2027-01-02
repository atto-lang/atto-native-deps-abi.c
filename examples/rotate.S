// Linux System V AMD64 or AAPCS64. Zero length permits null pointers.
.text
.globl rotate_octets
.hidden rotate_octets
#if defined(__x86_64__)
.type rotate_octets,@function
rotate_octets:
    testq %rdx, %rdx
    je 2f
1:
    movb (%rdi), %al
    rolb $1, %al
    movb %al, (%rsi)
    incq %rdi
    incq %rsi
    decq %rdx
    jne 1b
2:
    ret
.size rotate_octets, .-rotate_octets
.section .note.GNU-stack,"",@progbits
#elif defined(__aarch64__)
.type rotate_octets,%function
rotate_octets:
    cbz x2, 2f
1:
    ldrb w3, [x0], #1
    lsl w4, w3, #1
    orr w4, w4, w3, lsr #7
    strb w4, [x1], #1
    subs x2, x2, #1
    b.ne 1b
2:
    ret
.size rotate_octets, .-rotate_octets
.section .note.GNU-stack,"",%progbits
#else
#error "rotate_codec requires x86-64 or AArch64"
#endif
