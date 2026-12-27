.text
.globl xor_pair
.hidden xor_pair
.type xor_pair,@function
xor_pair:
    xorq %rsi, %rdi
    movq %rdi, (%rdx)
    xorl %eax, %eax
    ret
.size xor_pair, .-xor_pair
.section .note.GNU-stack,"",@progbits
