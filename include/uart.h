/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
#ifndef UART_H
#define UART_H

void uart_putc(char c);
void uart_puts(const char *s);
int uart_getc_nonblocking(void);

#endif
