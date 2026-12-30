; BLAKE2s's compression function (RFC 7693), for /dev/random (random.c).
; It is pkg's (usr/src/local/pkg/b2s.s), which has its ten rounds written
; out and is 14K.  This has one, and copies the message's words into M in
; the round's order first.
;
; b2sblock(h, m, t, last) takes the 64-byte block m into the hash h, 16
; words.  t is the count of bytes up to the end of m.  The first block,
; with t at most 64, sets h first: a 32-byte hash without a key.  V and M
; are static, so an interrupt must not call this.

%include "mch_defs.inc"

H       equ     6               ; the arguments, from BP
P       equ     8
LEN     equ     10
LAST    equ     12

        segment _BSS
V:      resw    32              ; v[0..15], 32-bit words, the low half first
M:      resw    32              ; the message's words, in the round's order

; HI:LO rotated left a bit: its top bit goes round through the carry
%macro ROL1 2
        shl     %2, 1
        rcl     %1, 1
        adc     %2, 0
%endmacro

; HI:LO rotated right 8 bits, from bytes H1 H0 L1 L0 to L0 H1 H0 L1:
; ROR8 H1, H0, L1, L0, the byte registers
%macro ROR8 4
        xchg    %3, %4
        xchg    %1, %2
        xchg    %3, %1
%endmacro

; G(a, b, c, d) with message words x and y:
;   a += b + x; d = (d ^ a) ror 16; c += d; b = (b ^ c) ror 12
;   a += b + y; d = (d ^ a) ror 8;  c += d; b = (b ^ c) ror 7
%macro G 6
        mov     si, [V+4*%1]
        mov     di, [V+4*%1+2]
        mov     ax, [V+4*%2]
        mov     bx, [V+4*%2+2]
        mov     bp, [V+4*%3]
        mov     cx, [V+4*%4]
        mov     dx, [V+4*%4+2]
        add     si, ax
        adc     di, bx
        add     si, [M+4*%5]
        adc     di, [M+4*%5+2]
        xor     cx, si
        xor     dx, di
        xchg    cx, dx                  ; ror 16
        add     bp, cx
        adc     [V+4*%3+2], dx
        xor     ax, bp
        xor     bx, [V+4*%3+2]
        xchg    ax, bx                  ; ror 16, then 4 bits left
        ROL1    bx, ax
        ROL1    bx, ax
        ROL1    bx, ax
        ROL1    bx, ax
        add     si, ax
        adc     di, bx
        add     si, [M+4*%6]
        adc     di, [M+4*%6+2]
        xor     cx, si
        xor     dx, di
        ROR8    dh, dl, ch, cl
        add     bp, cx
        adc     [V+4*%3+2], dx
        xor     ax, bp
        xor     bx, [V+4*%3+2]
        ROR8    bh, bl, ah, al          ; ror 8, then a bit left
        ROL1    bx, ax
        mov     [V+4*%1], si
        mov     [V+4*%1+2], di
        mov     [V+4*%2], ax
        mov     [V+4*%2+2], bx
        mov     [V+4*%3], bp
        mov     [V+4*%4], cx
        mov     [V+4*%4+2], dx
%endmacro

        segment MCH_TEXT
IV:
        dw      0xe667, 0x6a09, 0xae85, 0xbb67, 0xf372, 0x3c6e, 0xf53a, 0xa54f
        dw      0x527f, 0x510e, 0x688c, 0x9b05, 0xd9ab, 0x1f83, 0xcd19, 0x5be0

; SIGMA, each entry times 4: the offset in m of each word of M
SIGMA:
        db       0,  4,  8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60
        db      56, 40, 16, 32, 36, 60, 52, 24,  4, 48,  0,  8, 44, 28, 20, 12
        db      44, 32, 48,  0, 20,  8, 60, 52, 40, 56, 12, 24, 28,  4, 36, 16
        db      28, 36, 12,  4, 52, 48, 44, 56,  8, 24, 20, 40, 16,  0, 60, 32
        db      36,  0, 20, 28,  8, 16, 40, 60, 56,  4, 44, 48, 24, 32, 12, 52
        db       8, 48, 24, 40,  0, 44, 32, 12, 16, 52, 28, 20, 60, 56,  4, 36
        db      48, 20,  4, 60, 56, 52, 16, 40,  0, 28, 24, 12, 36,  8, 32, 44
        db      52, 44, 28, 56, 48,  4, 12, 36, 20,  0, 60, 16, 32, 24,  8, 40
        db      24, 60, 56, 36, 44, 12,  0, 32, 48,  8, 52, 28,  4, 16, 40, 20
        db      40,  8, 32, 16, 28, 24,  4, 20, 60, 44, 36, 56, 12, 48, 52,  0
SIGEND:

ENTRY b2sblock
        push    bp
        mov     bp, sp
        push    si
        push    di
        push    ds
        pop     es
        cld
        cmp     word [bp+LEN], 64
        ja      .hset
        mov     si, IV
        mov     di, [bp+H]
        mov     cx, 16
        db      0x2E                    ; from CS
        rep movsw
        mov     bx, [bp+H]              ; 32 bytes of hash, no key, no tree
        xor     word [bx], 0x0020
        xor     word [bx+2], 0x0101
.hset:  mov     si, [bp+H]              ; v[0..7] = h
        mov     di, V
        mov     cx, 16
        rep movsw
        mov     si, IV                  ; v[8..15] = the IV
        mov     cx, 16
        db      0x2E                    ; from CS
        rep movsw
        mov     ax, [bp+LEN]            ; v[12] ^= t
        xor     [V+48], ax
        cmp     word [bp+LAST], 0       ; the last block: v[14] = ~v[14]
        je      .start
        not     word [V+56]
        not     word [V+58]
.start: mov     si, SIGMA
        push    bp

; A round.  SI is its line of SIGMA, and the caller's BP is on the stack.

.round: pop     bp
        push    bp
        mov     dx, [bp+P]
        mov     di, M
        mov     cx, 16
.word:  xor     bx, bx
        mov     bl, [cs:si]
        inc     si
        add     bx, dx
        mov     ax, [bx]
        stosw
        mov     ax, [bx+2]
        stosw
        loop    .word
        push    si
        G       0, 4, 8, 12, 0, 1
        G       1, 5, 9, 13, 2, 3
        G       2, 6, 10, 14, 4, 5
        G       3, 7, 11, 15, 6, 7
        G       0, 5, 10, 15, 8, 9
        G       1, 6, 11, 12, 10, 11
        G       2, 7, 8, 13, 12, 13
        G       3, 4, 9, 14, 14, 15
        pop     si
        cmp     si, SIGEND
        jae     .done
        jmp     .round
.done:  pop     bp

; h[i] ^= v[i] ^ v[i + 8]

        mov     bx, [bp+H]
        mov     si, V
        mov     cx, 16
.out:   lodsw
        xor     ax, [si+30]
        xor     [bx], ax
        add     bx, 2
        loop    .out
        pop     di
        pop     si
        pop     bp
        retf
