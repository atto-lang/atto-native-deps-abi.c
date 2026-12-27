.text
.global xor_pair
.hidden xor_pair
.type xor_pair,%function
xor_pair:
    eor x0, x0, x1
    str x0, [x2]
    mov w0, wzr
    ret
.size xor_pair, .-xor_pair
.section .note.GNU-stack,"",%progbits
