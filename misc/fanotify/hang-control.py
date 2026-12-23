"""Control without nydus: timers, eventfd/epoll wakeups and fsync on the loop-mounted ext4 in
argv[1]. Prints the worst latencies; a lost wakeup shows as a hang or a latency of seconds."""
import os
import select
import sys
import threading
import time

END = time.monotonic() + 10
worst = {}


def note(kind, seconds):
    worst[kind] = max(worst.get(kind, 0), seconds)


def timer():
    while time.monotonic() < END:
        t = time.monotonic()
        time.sleep(0.001)
        note("timer", time.monotonic() - t)


def ping(mine, other, first):
    ep = select.epoll()
    ep.register(mine, select.EPOLLIN)
    if first:
        os.eventfd_write(other, 1)
    while time.monotonic() < END:
        t = time.monotonic()
        ep.poll()
        note("eventfd", time.monotonic() - t)
        os.eventfd_read(mine)
        os.eventfd_write(other, 1)
    os.eventfd_write(other, 1)


def disk(n):
    while time.monotonic() < END:
        t = time.monotonic()
        with open(f"{sys.argv[1]}/f{n}", "wb") as f:
            f.write(os.urandom(1 << 20))
            f.flush()
            os.fsync(f.fileno())
        note("fsync", time.monotonic() - t)


threads = [threading.Thread(target=timer) for _ in range(4)]
threads += [threading.Thread(target=disk, args=(n,)) for n in range(3)]
for _ in range(8):
    a, b = os.eventfd(0), os.eventfd(0)
    threads += [threading.Thread(target=ping, args=(a, b, True)), threading.Thread(target=ping, args=(b, a, False))]
for t in threads:
    t.start()
for t in threads:
    t.join()
print("worst latency", {k: round(v, 3) for k, v in worst.items()})
print("==== CONTROL:", "PASS" if max(worst.values()) < 5 else "SLOW", "====")
