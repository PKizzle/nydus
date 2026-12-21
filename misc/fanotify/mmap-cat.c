// Prints the file named by its argument through a private read-only mapping, so a read the
// fanotify daemon denies arrives as SIGBUS rather than as a read(2) error. With -w it first asks
// for the whole file to be read ahead (POSIX_FADV_WILLNEED, then MADV_WILLNEED on the mapping).
//
//   cc -static -O2 -o mmap-cat misc/fanotify/mmap-cat.c
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    struct stat st;
    int willneed = argc == 3 && strcmp(argv[1], "-w") == 0;
    const char *path = argc == 2 + willneed ? argv[1 + willneed] : NULL;
    int fd = path ? open(path, O_RDONLY) : -1;
    if (fd < 0 || fstat(fd, &st) != 0) {
        perror(path ? path : "usage: mmap-cat [-w] <file>");
        return 1;
    }
    if (st.st_size == 0)
        return 0;
    if (willneed)
        posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED);
    char *p = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (willneed)
        madvise(p, st.st_size, MADV_WILLNEED);
    return fwrite(p, 1, st.st_size, stdout) == (size_t)st.st_size ? 0 : 1;
}
