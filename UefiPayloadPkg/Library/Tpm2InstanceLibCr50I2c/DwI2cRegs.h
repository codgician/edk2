/** @file
  Synopsys DesignWare I2C controller registers used by Intel LPSS.

  Register names and offsets follow Slim Bootloader's BaseSerialIoI2cLib
  (Silicon/CommonSocPkg/Library/BaseSerialIoI2cLib/SerialIoI2cRegs.h).

  Copyright (c) 2020 - 2024, Intel Corporation. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#pragma once

#define R_I2C_MEM_CON             0x00
#define B_I2C_MEM_MASTER_MODE     BIT0
#define B_I2C_MEM_SLAVE_DISABLE   BIT6
#define R_I2C_MEM_TAR             0x04
#define R_I2C_MEM_DATA_CMD        0x10
#define B_I2C_MEM_CMD_READ        BIT8
#define B_I2C_MEM_CMD_STOP        BIT9
#define R_I2C_MEM_INTR_MASK       0x30
#define R_I2C_MEM_RAW_INTR_STAT   0x34
#define B_I2C_MEM_INTR_STOP_DET   BIT9
#define B_I2C_MEM_INTR_TX_ABRT    BIT6
#define R_I2C_MEM_CLR_INTR        0x40
#define R_I2C_MEM_CLR_TX_ABRT     0x54
#define R_I2C_MEM_ENABLE          0x6C
#define R_I2C_MEM_STATUS          0x70
#define B_I2C_MEM_STATUS_RFNE     BIT3
#define B_I2C_MEM_STATUS_TFNF     BIT1
#define R_I2C_MEM_TX_ABRT_SOURCE  0x80
#define R_I2C_MEM_ENABLE_STATUS   0x9C
#define B_I2C_MEM_EN              BIT0
#define R_I2C_MEM_COMP_PARAM      0xF4
#define R_I2C_MEM_COMP_TYPE       0xFC
//
// IC_COMP_TYPE value of the DW_apb_i2c component ("DW" 0x0140)
//
#define V_I2C_MEM_COMP_TYPE_DW_APB  0x44570140
