#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/auxv.h>
#include <assert.h>


#define RELOC_DELTA ((uintptr_t)0x01000000) /* 16MB */

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static size_t page_size;

static void perror_exit(const char *s) {
    perror(s);
    exit(EXIT_FAILURE);
}

static void xread_or_die(int fd, void *buf, size_t n, off_t off) {
    ssize_t r;
    if (lseek(fd, off, SEEK_SET) < 0) perror_exit("lseek");
    size_t total = 0;
    while (total < n) {
        r = read(fd, (char*)buf + total, n - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            perror_exit("read");
        }
        if (r == 0) break;
        total += r;
    }
    if (total < n) {
        fprintf(stderr, "short read\n");
        exit(EXIT_FAILURE);
    }
}

static int phflags_to_prot(uint32_t pf) {
    int prot = 0;
    if (pf & PF_R) prot |= PROT_READ;
    if (pf & PF_W) prot |= PROT_WRITE;
    if (pf & PF_X) prot |= PROT_EXEC;
    return prot;
}

static inline uintptr_t page_down(uintptr_t a) {
    return a & ~(page_size - 1);
}
static inline uintptr_t page_up(uintptr_t a) {
    return (a + page_size - 1) & ~(page_size - 1);
}


typedef struct {
    Elf64_auxv_t *vec;
    size_t count;
} auxv_buf_t;

static auxv_buf_t read_auxv(void) {
    auxv_buf_t out = {0};
    FILE *f = fopen("/proc/self/auxv", "rb");
    if (!f) perror_exit("fopen /proc/self/auxv");
    size_t cap = 32;
    out.vec = calloc(cap, sizeof(Elf64_auxv_t));
    if (!out.vec) perror_exit("calloc auxv");
    size_t idx = 0;
    while (1) {
        Elf64_auxv_t a;
        if (fread(&a, sizeof(a), 1, f) != 1) break;
        if (idx >= cap) {
            cap *= 2;
            out.vec = realloc(out.vec, cap * sizeof(Elf64_auxv_t));
            if (!out.vec) perror_exit("realloc auxv");
        }
        out.vec[idx++] = a;
        if (a.a_type == AT_NULL) break;
    }
    fclose(f);
    out.count = idx;
    return out;
}


static void *build_stack_for_relocated_target(char *const targ_argv[], char *const envp[],
                                             Elf64_Ehdr *ehdr, Elf64_auxv_t *auxv, size_t aux_count,
                                             uintptr_t relocated_phdr, int phnum, uintptr_t relocated_entry) {
    const size_t STACK_SZ = 8 * 1024 * 1024;
    void *stack_mem = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack_mem == MAP_FAILED) perror_exit("mmap stack");
    uintptr_t stack_top = (uintptr_t)stack_mem + STACK_SZ;

    int argc = 0;
    while (targ_argv && targ_argv[argc]) argc++;
    int envc = 0;
    while (envp && envp[envc]) envc++;

    size_t strings_total = 0;
    for (int i = 0; i < argc; ++i) strings_total += strlen(targ_argv[i]) + 1;
    for (int i = 0; i < envc; ++i) strings_total += strlen(envp[i]) + 1;

    uintptr_t str_area_end = page_down(stack_top - 128);
    uintptr_t str_area_start = page_down(str_area_end - strings_total - 4096);

    uintptr_t cur_str = str_area_start;
    uintptr_t meta_start = page_up(cur_str + strings_total);
    uintptr_t p = meta_start;
    p = (p + 15) & ~((uintptr_t)15);

    uintptr_t auxv_ptr = p;
    size_t auxv_bytes = aux_count * sizeof(Elf64_auxv_t);
    memcpy((void*)auxv_ptr, auxv, auxv_bytes);
    p += auxv_bytes;

    uintptr_t envp_ptr = p;
    size_t envp_bytes = (envc + 1) * sizeof(uint64_t);
    p += envp_bytes;

    uintptr_t argv_ptr = p;
    size_t argv_bytes = (argc + 1) * sizeof(uint64_t);
    p += argv_bytes;

    uintptr_t argc_pos = p;
    p += sizeof(uint64_t);
    uintptr_t entry_slot = p;
    p += sizeof(uint64_t);

    uintptr_t final_top = page_up(p);
    if (final_top + 64 > stack_top) {
        fprintf(stderr, "stack overflow building\n");
        exit(1);
    }

    uintptr_t s = cur_str;
    for (int i = 0; i < argc; ++i) {
        size_t L = strlen(targ_argv[i]) + 1;
        memcpy((void*)s, targ_argv[i], L);
        ((uint64_t*)(argv_ptr))[i] = (uint64_t)s;
        s += L;
    }
    ((uint64_t*)(argv_ptr))[argc] = 0;

    for (int i = 0; i < envc; ++i) {
        size_t L = strlen(envp[i]) + 1;
        memcpy((void*)s, envp[i], L);
        ((uint64_t*)(envp_ptr))[i] = (uint64_t)s;
        s += L;
    }
    ((uint64_t*)(envp_ptr))[envc] = 0;

    Elf64_auxv_t *aux_dest = (Elf64_auxv_t*)auxv_ptr;
    size_t null_idx = 0;
    int found_phdr = 0, found_phnum = 0, found_pagesz = 0, found_entry = 0;
    size_t count = aux_count;
    for (size_t i = 0; i < count; ++i) {
        if (aux_dest[i].a_type == AT_NULL) { null_idx = i; break; }
        if (aux_dest[i].a_type == AT_PHDR) { aux_dest[i].a_un.a_val = relocated_phdr; found_phdr = 1; }
        if (aux_dest[i].a_type == AT_PHNUM) { aux_dest[i].a_un.a_val = phnum; found_phnum = 1; }
        if (aux_dest[i].a_type == AT_PAGESZ) { aux_dest[i].a_un.a_val = page_size; found_pagesz = 1; }
        if (aux_dest[i].a_type == AT_ENTRY) { aux_dest[i].a_un.a_val = relocated_entry; found_entry = 1; }
    }
    size_t write_idx = null_idx;
    if (!found_phdr) { aux_dest[write_idx].a_type = AT_PHDR; aux_dest[write_idx++].a_un.a_val = relocated_phdr; }
    if (!found_phnum) { aux_dest[write_idx].a_type = AT_PHNUM; aux_dest[write_idx++].a_un.a_val = phnum; }
    if (!found_pagesz) { aux_dest[write_idx].a_type = AT_PAGESZ; aux_dest[write_idx++].a_un.a_val = page_size; }
    if (!found_entry) { aux_dest[write_idx].a_type = AT_ENTRY; aux_dest[write_idx++].a_un.a_val = relocated_entry; }
    aux_dest[write_idx].a_type = AT_NULL;
    aux_dest[write_idx].a_un.a_val = 0;

    *((uint64_t*)argc_pos) = (uint64_t)argc;
    *((uint64_t*)entry_slot) = (uint64_t)relocated_entry;

    return (void*)entry_slot;
}


__attribute__((noreturn)) static void jump_to_new_stack_and_entry(void *new_sp) {
    asm volatile(
        "movq %0, %%rsp\n"
        "xor %%rax, %%rax\n"
        "xor %%rbx, %%rbx\n"
        "xor %%rcx, %%rcx\n"
        "xor %%rdx, %%rdx\n"
        "xor %%rsi, %%rsi\n"
        "xor %%rdi, %%rdi\n"
        "xor %%r8, %%r8\n"
        "xor %%r9, %%r9\n"
        "xor %%r10, %%r10\n"
        "xor %%r11, %%r11\n"
        "xor %%r12, %%r12\n"
        "xor %%r13, %%r13\n"
        "xor %%r14, %%r14\n"
        "xor %%r15, %%r15\n"
        "ret\n"
        : : "r"(new_sp) : "memory"
    );
    __builtin_unreachable();
}

int main(int argc, char **argv, char **envp) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <target-path> [args...]\n", argv[0]);
        return 2;
    }
    page_size = sysconf(_SC_PAGESIZE);

    const char *target = argv[1];
    int fd = open(target, O_RDONLY);
    if (fd < 0) perror_exit("open target");

    Elf64_Ehdr ehdr;
    xread_or_die(fd, &ehdr, sizeof(ehdr), 0);
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0) { fprintf(stderr,"not ELF\n"); return 1; }
    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64) { fprintf(stderr,"need ELF64\n"); return 1; }
    if (ehdr.e_machine != EM_X86_64) { fprintf(stderr,"not x86_64\n"); return 1; }

    Elf64_Phdr *phdrs = calloc(ehdr.e_phnum, ehdr.e_phentsize);
    if (!phdrs) perror_exit("calloc phdrs");
    xread_or_die(fd, phdrs, ehdr.e_phnum * ehdr.e_phentsize, ehdr.e_phoff);


    uintptr_t delta = RELOC_DELTA;


    for (int i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD) continue;

        uintptr_t seg_vaddr = ph->p_vaddr;
        off_t seg_offset = ph->p_offset;
        size_t seg_filesz = ph->p_filesz;
        size_t seg_memsz = ph->p_memsz;


        uintptr_t rel_vaddr = seg_vaddr + delta;
        uintptr_t map_start = page_down(rel_vaddr);
        off_t map_offset = page_down(seg_offset);
        size_t map_end = page_up(rel_vaddr + seg_memsz);
        size_t map_len = map_end - map_start;

        int prot = phflags_to_prot(ph->p_flags);

        void *m = mmap((void*)map_start, map_len, prot, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, map_offset);
        if (m == MAP_FAILED) {
            if (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS) {
                m = mmap((void*)map_start, map_len, prot, MAP_PRIVATE | MAP_FIXED, fd, map_offset);
            }
            if (m == MAP_FAILED) {
                fprintf(stderr, "mmap failed seg %d addr %#jx len %#zx errno=%d (%s)\n",
                        i, (uintmax_t)map_start, map_len, errno, strerror(errno));
                perror_exit("mmap segment");
            }
        }

        if (seg_memsz > seg_filesz) {
            uintptr_t bss_start = rel_vaddr + seg_filesz;
            uintptr_t bss_end = rel_vaddr + seg_memsz;
            uintptr_t bss_page_start = page_up(bss_start);
            if (bss_page_start < bss_end) {
                size_t anon_len = page_up(bss_end) - bss_page_start;
                void *a = mmap((void*)bss_page_start, anon_len, prot,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (a == MAP_FAILED) {
                }
            }
            uintptr_t tail_page = page_down(bss_start);
            if (bss_start < bss_end) {
                uintptr_t upto = bss_end < (tail_page + page_size) ? bss_end : (tail_page + page_size);
                size_t bytes = upto - bss_start;
                if (bytes > 0) {
                    void *ptr = (void*)bss_start;
                    memset(ptr, 0, bytes);
                }
            }
        }

        fprintf(stderr, "map seg %d: orig_vaddr=%#jx -> mapped_at=%#jx file_offset=%#jx size=%#zx prot=%s\n",
                i, (uintmax_t)seg_vaddr, (uintmax_t)map_start, (uintmax_t)seg_offset, map_len,
                (prot & PROT_READ ? "r" : "") );
    }


    uintptr_t relocated_phdr = (uintptr_t)(ehdr.e_phoff + RELOC_DELTA + /* base: file p_vaddr 0? */ 0);
    uintptr_t base_in_file = 0;
    for (int i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) { base_in_file = phdrs[i].p_vaddr; break; }
    }
    if (base_in_file == 0) base_in_file = 0; /* best effort */
    relocated_phdr = base_in_file + ehdr.e_phoff + RELOC_DELTA;

    uintptr_t relocated_entry = ehdr.e_entry + RELOC_DELTA;


    auxv_buf_t auxv_buf = read_auxv();

    size_t aux_count = auxv_buf.count;
    Elf64_auxv_t *aux_copy = malloc(aux_count * sizeof(Elf64_auxv_t));
    memcpy(aux_copy, auxv_buf.vec, aux_count * sizeof(Elf64_auxv_t));


    int targ_argc = argc - 1;
    char **targv = calloc(targ_argc + 1, sizeof(char*));
    for (int i = 0; i < targ_argc; ++i) targv[i] = argv[i + 1];
    targv[targ_argc] = NULL;

    void *new_sp = build_stack_for_relocated_target(targv, envp, &ehdr, aux_copy, aux_count,
                                                    relocated_phdr, ehdr.e_phnum, relocated_entry);

    close(fd);
    fprintf(stderr, "transferring control to relocated entry %#jx (delta %#jx) with stack at %p\n",
            (uintmax_t)relocated_entry, (uintmax_t)RELOC_DELTA, new_sp);
    jump_to_new_stack_and_entry(new_sp);

    return 0;
}
