.. zephyr:code-sample:: xen-riscv-dom0less
   :name: RISC-V dom0less Xen guest

   Discover Xen's SBI services and wake a Zephyr thread from a timer interrupt.

The sample reads the supervisor binary interface (SBI) implementation ID and
version supplied by Xen and probes the BASE and TIME extensions. It then
blocks a thread on a semaphore. After 100 ms the Zephyr timer callback
releases the semaphore. The thread checks that the callback ran in interrupt
context and that the timer did not expire early.

See :zephyr:board:`xen_rv64` for the firmware and hypervisor revisions,
build commands, QEMU launcher, and expected output.
