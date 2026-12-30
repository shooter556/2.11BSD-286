; ChaCha20's block function and Poly1305's block step (NASM), in the large
; model.  void cc20_asm(uint32_t x[16], const uint32_t in[16]): x = the
; keystream block, as words.  void poly_asm(uint16_t h[9], const uint16_t
; r[8]): h = h * r mod 2^130 - 5, partly reduced.
        bits    16
        cpu     286
        segment cc20_TEXT public align=2 class=CODE
        segment _DATA public align=2 class=DATA
        segment _BSS public align=2 class=BSS
        group   DGROUP _DATA _BSS
        segment _BSS
V:      resw    32
T:      resw    18
U:      resw    10
        segment cc20_TEXT

%macro ROL1 2
        shl     %2, 1
        rcl     %1, 1
        adc     %2, 0
%endmacro

; a in DI:SI, b in BX:AX, c's low word in BP, d in DX:CX
%macro QR 4
        mov     si, [V+4*%1]
        mov     di, [V+4*%1+2]
        mov     ax, [V+4*%2]
        mov     bx, [V+4*%2+2]
        mov     bp, [V+4*%3]
        mov     cx, [V+4*%4]
        mov     dx, [V+4*%4+2]
        add     si, ax
        adc     di, bx
        xor     cx, si
        xor     dx, di
        xchg    cx, dx                  ; rol 16
        add     bp, cx
        adc     [V+4*%3+2], dx
        xor     ax, bp
        xor     bx, [V+4*%3+2]
        xchg    al, ah                  ; rol 8: H1 H0 L1 L0 to H0 L1 L0 H1
        xchg    bl, bh
        xchg    al, bl
        ROL1    bx, ax                  ; and 4 more
        ROL1    bx, ax
        ROL1    bx, ax
        ROL1    bx, ax
        add     si, ax
        adc     di, bx
        xor     cx, si
        xor     dx, di
        xchg    cl, ch                  ; rol 8
        xchg    dl, dh
        xchg    cl, dl
        add     bp, cx
        adc     [V+4*%3+2], dx
        mov     [V+4*%3], bp
        xor     ax, bp
        xor     bx, [V+4*%3+2]
        xchg    al, ah                  ; rol 8, then ror 1
        xchg    bl, bh
        xchg    al, bl
        mov     bp, ax
        shr     bp, 1
        rcr     bx, 1
        rcr     ax, 1
        mov     [V+4*%1], si
        mov     [V+4*%1+2], di
        mov     [V+4*%2], ax
        mov     [V+4*%2+2], bx
        mov     [V+4*%4], cx
        mov     [V+4*%4+2], dx
%endmacro

        global  _cc20_asm
_cc20_asm:
        push    bp
        mov     bp, sp
        push    si
        push    di
        push    ds
        push    ss
        pop     es
        cld
        lds     si, [bp+10]
        mov     di, V
        mov     cx, 32
        rep movsw
        push    ss
        pop     ds
        push    bp
        mov     cx, 10
.rnd:   push    cx
        QR      0, 4, 8, 12
        QR      1, 5, 9, 13
        QR      2, 6, 10, 14
        QR      3, 7, 11, 15
        QR      0, 5, 10, 15
        QR      1, 6, 11, 12
        QR      2, 7, 8, 13
        QR      3, 4, 9, 14
        pop     cx
        dec     cx
        jz      .done
        jmp     .rnd
.done:  pop     bp
        les     di, [bp+6]
        lds     si, [bp+10]
%assign i 0
%rep 16
        mov     ax, [si+i]
        mov     dx, [si+i+2]
        add     ax, [ss:V+i]
        adc     dx, [ss:V+i+2]
        mov     [es:di+i], ax
        mov     [es:di+i+2], dx
%assign i i+4
%endrep
        pop     ds
        pop     di
        pop     si
        pop     bp
        retf

        global  _poly_asm
_poly_asm:
        push    bp
        mov     bp, sp
        push    si
        push    di
        push    ds
        push    ss
        pop     es
        cld
        xor     ax, ax
        mov     di, T
        mov     cx, 18
        rep stosw
        lds     si, [bp+6]
        les     bx, [bp+10]
        push    bp
%assign i 0
%rep 9
        mov     bp, [si+2*i]
        xor     cx, cx
%assign j 0
%rep 8
        mov     ax, [es:bx+2*j]
        mul     bp
        add     ax, cx
        adc     dx, 0
        add     [ss:T+2*(i+j)], ax
        adc     dx, 0
        mov     cx, dx
%assign j j+1
%endrep
        mov     [ss:T+2*(i+8)], cx
%assign i i+1
%endrep
        pop     bp
; c = the product from bit 130 up, times 4: T[8..16] less two bits.
; h = the low 130 bits + c + c / 4
        les     di, [bp+6]
        push    ss
        pop     ds
        mov     dx, [T+16]
        mov     bx, dx
        and     bx, 3                   ; the low part's top word
        and     dx, 0fffch
        mov     [T+16], dx
%assign k 0
%rep 9
        mov     ax, [T+16+2*k]
        mov     [U+2*k], ax
%assign k k+1
%endrep
%rep 2
        shr     word [U+16], 1
%assign k 7
%rep 8
        rcr     word [U+2*k], 1
%assign k k-1
%endrep
%endrep
        mov     ax, [T]                 ; low + c
        add     ax, [T+16]
        mov     [es:di], ax
%assign k 1
%rep 7
        mov     ax, [T+2*k]
        adc     ax, [T+16+2*k]
        mov     [es:di+2*k], ax
%assign k k+1
%endrep
        adc     bx, [T+32]
        mov     ax, [U]                 ; + c / 4
        add     [es:di], ax
%assign k 1
%rep 7
        mov     ax, [U+2*k]
        adc     [es:di+2*k], ax
%assign k k+1
%endrep
        adc     bx, [U+16]
        mov     [es:di+16], bx
        pop     ds
        pop     di
        pop     si
        pop     bp
        retf
