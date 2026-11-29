/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/* https://docs.kernel.org/arch/riscv/boot-image-header.html */
	.section .riscv_image_header, "ax", @progbits
	.option push
	.option norvc
	j	CONFIG_KERNEL_ENTRY
	.word	0
	.dword	CONFIG_RISCV_IMAGE_HEADER_LOAD_OFFSET
	.dword	_image_ram_size		/* Includes BSS and noinit */
	.dword	0			/* Kernel flags, little-endian */
	.word	2			/* Header version 0.2 */
	.word	0			/* Reserved */
	.dword	0			/* Reserved */
	.ascii	"RISCV\0\0\0"
	.ascii	"RSC\005"
	.word	0			/* No PE/COFF header */
	.option pop
