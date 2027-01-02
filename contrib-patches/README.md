# OPD2515 iPadOS 27 独立修复补丁集

面向 `aigogogo123/opd2515-ipados27-flasher` 整理的 10 份独立补丁（全纯文本 unified diff，无二进制块）。

| 序号 | 目录 | 目标树 | 变更规模 | 依赖说明 |
|---:|---|---|---|---|
| 01 | `01-smc-charge-limit` | opd2515-release | 1 文件，+10 / -10 | 基于 `patches/build72/` 独立应用 |
| 02 | `02-backlight-wake-sync` | opd2515-release | 5 文件，+37 / -1 | 基于 `patches/build72/` 独立应用 |
| 03 | `03-fastchg-audio-backlight-curves` | opd2515-release | 11 文件，+284 / -67 | 基于 `patches/build72/` 独立应用 |
| 04 | `04-dark-sleep-lpm-defaults` | opd2515-release | 10 文件，+154 / -10 | 基于 `patches/build72/` 独立应用 |
| 05 | `05-dt2w-gpio55-pdc-irq` | opd2515-release | 3 文件，+191 / -17 | 基于 `patches/build72/` 独立应用 |
| 06 | `06-smartpa-s2-and-audiopd-recovery` | opd2515-release | 17 文件，+5201 / -189 | 基于 `patches/build72/` 独立应用 |
| 07 | `07-apple-music-bridge-fixes` | UniXNU | 4 文件，+450 / -31 | 基于 `patches/build72/` 独立应用 |
| 08 | `08-ipados-inplace-esp-flasher` | opd2515-release | 2 文件，+1625 / -0 | 纯新增，独立应用 |
| 09 | `09-screen-toggle-audio-noise-fix` | opd2515-release | 6 文件，+73 / -11 | 叠合在 03、04、06 之上 |
| 10 | `10-ipados27-storage-compat` | opd2515-release | 8 文件，+768 / -6 | 基于 `patches/build72/` 独立应用 |
