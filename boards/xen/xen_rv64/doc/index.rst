.. zephyr:board:: xen_rv64

Xen RV64 guest on QEMU
######################

The ``xen_rv64`` board runs Zephyr as a single-vCPU RISC-V guest (DomU).
OpenSBI starts Xen on QEMU's ``virt`` machine. Xen then boots Zephyr from a
domain described in its host devicetree. This dom0less configuration boots
directly into the guest without a Linux control domain.

The guest has 128 MiB of RAM starting at ``0x80000000`` and a 10 MHz timebase.
It uses Xen's SBI TIME extension for timer interrupts. Console output goes
through SBI DBCN or, when advertised as a fallback, legacy putchar.
The board does not require a guest UART or a memory-mapped timer.

Build the guest
***************

The following commands use an Ubuntu 24.04 host, QEMU 8.2.2, Python 3.12,
and the Zephyr SDK version recorded in this checkout (1.0.1). Install the
:ref:`Zephyr host dependencies <install_dependencies_ubuntu>` and the tools for
building firmware and running QEMU:

.. code-block:: shell

   sudo apt install build-essential gcc-riscv64-linux-gnu flex bison bc \
       libssl-dev libelf-dev device-tree-compiler libfdt-dev qemu-system-misc

Run the remaining commands from one workspace directory. The test branch
contains the board, guest drivers, sample, and launcher:

.. code-block:: shell

   mkdir xen-domu && cd xen-domu
   git clone -b integration/xen-riscv64-domu https://github.com/carlocaione/zephyr.git zephyr
   python3 -m venv .venv
   . .venv/bin/activate
   python -m pip install -r zephyr/scripts/requirements-base.txt
   west init -l zephyr
   west sdk install --gnu-toolchains riscv64-zephyr-elf
   west build -b xen_rv64 -d build-guest zephyr/samples/boards/xen/riscv_dom0less

An existing Zephyr SDK 1.0.1 installation with the RISC-V toolchain also
works. Set ``ZEPHYR_SDK_INSTALL_DIR`` to its path in place of running
``west sdk install``. This board and sample build without external west modules.

Build OpenSBI and Xen
*********************

The guest needs a Xen revision that supports dom0less RISC-V domains and
the supervisor timer service. The commit below is from
`Xen RISC-V development MR !53 <https://gitlab.com/xen-project/people/olkur/xen/-/merge_requests/53>`_.
It also implements DBCN. Pinning the commit keeps the guest ABI reproducible
as Xen development continues.

.. code-block:: shell

   git clone --depth 1 --branch v1.9 https://github.com/riscv-software-src/opensbi.git opensbi
   make -C opensbi -j"$(nproc)" PLATFORM=generic CROSS_COMPILE=riscv64-linux-gnu-

   git init xen
   git -C xen remote add origin https://gitlab.com/xen-project/people/olkur/xen.git
   git -C xen fetch --depth 1 origin ebd0d5cb8f425909edc7d1e3369cc01d03c40758
   git -C xen checkout --detach FETCH_HEAD
   make -C xen/xen XEN_TARGET_ARCH=riscv64 CROSS_COMPILE=riscv64-linux-gnu- riscv64_defconfig
   make -C xen/xen -j"$(nproc)" XEN_TARGET_ARCH=riscv64 CROSS_COMPILE=riscv64-linux-gnu-

Boot and verify
***************

.. code-block:: shell

   zephyr/boards/xen/xen_rv64/support/run_qemu.sh \
       opensbi/build/platform/generic/firmware/fw_dynamic.bin \
       xen/xen/xen build-guest/zephyr/zephyr.bin

The launcher dumps QEMU's host DTB, adds a domain and guest image module
under ``/chosen``, and boots the same machine configuration with that DTB.
QEMU stages the flat image at host address ``0x90000000``. Xen reads the
RISC-V Image header and loads the guest at its linked address. Pass the
generated ``zephyr.bin`` and keep its adjacent ``.config`` so the launcher
can read the guest RAM size.

After the OpenSBI and Xen banners, look for these guest messages. The
elapsed time can vary:

.. code-block:: console

   (d1) Hello World! Zephyr RV64 DomU
   (d1) SBI provider: Xen (ID 7), spec 2.0
   (d1) SBI extensions: BASE=yes, TIME=yes
   (d1) PASS: timer IRQ woke Zephyr after 103 ms

The last line confirms that a timer interrupt woke a blocked guest thread.
Press :kbd:`Ctrl+A`, release, then press :kbd:`x` to exit QEMU.

To try a stock application, build it for the same board and pass its binary
as the launcher's third argument:

.. code-block:: shell

   west build -b xen_rv64 -d build-hello zephyr/samples/hello_world
   zephyr/boards/xen/xen_rv64/support/run_qemu.sh \
       opensbi/build/platform/generic/firmware/fw_dynamic.bin \
       xen/xen/xen build-hello/zephyr/zephyr.bin
