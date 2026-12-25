package doveadm

/*
#include <getopt.h>
#include <stdlib.h>

static void dp_getopt_reset(void)
{
	optind = 0;
	opterr = 0;
	optarg = NULL;
}

static int dp_getopt_long(int argc, char **argv, const char *optstring, const struct option *longopts,
			  int *index, int *opt)
{
	int c;

	*index = -1;
	c = getopt_long(argc, argv, optstring, longopts, index);
	*opt = optopt;
	return c;
}

static char *dp_optarg(void)
{
	return optarg;
}

static int dp_optind(void)
{
	return optind;
}

static void dp_set_option(struct option *o, const char *name, int has_arg, int val)
{
	o->name = name;
	o->has_arg = has_arg;
	o->flag = NULL;
	o->val = val;
}
*/
import "C"

import (
	"math"
	"sync"
	"unsafe"
)

// longOption is one struct option of getopt_long.
type longOption struct {
	name   string
	hasArg bool
	val    byte
}

// gotOption is one return of getopt_long: c is the option's character, 0 for a long
// option without one, which index names, '?' or ':'. arg is optarg and optopt optopt.
type gotOption struct {
	c      int
	index  int
	arg    string
	optopt int
}

// getoptMu guards getopt_long's global state.
var getoptMu sync.Mutex

// getoptLong runs the C library's getopt_long over argv until it returns -1, with
// getopt's state reset first and its error messages off. It returns what each call
// returned and the arguments from optind on, in the order getopt_long left argv in, and
// optarg as the last call left it, which is nil when that is NULL. Every value is copied
// before argv's C strings are freed. The reset sets optarg to NULL, since musl's
// getopt_long leaves it alone when it returns -1 before it looks at an option, so it
// never points into the freed strings of an earlier call.
//
// optind 0 is the reset i_getopt_reset makes on glibc. On musl it is a full reset too,
// the place inside a bundle of short options included, which i_getopt_reset does not
// make there: it sets optind to 1, which keeps that place.
func getoptLong(argv []string, optstring string, longs []longOption) ([]gotOption, []string, *string) {
	getoptMu.Lock()
	defer getoptMu.Unlock()
	var strs []*C.char
	cstr := func(s string) *C.char {
		p := C.CString(s)
		strs = append(strs, p)
		return p
	}
	defer func() {
		for _, p := range strs {
			C.free(unsafe.Pointer(p))
		}
	}()
	cargv := (**C.char)(C.calloc(C.size_t(len(argv)+1), C.size_t(unsafe.Sizeof((*C.char)(nil)))))
	defer C.free(unsafe.Pointer(cargv))
	av := unsafe.Slice(cargv, len(argv)+1)
	for i, a := range argv {
		av[i] = cstr(a)
	}
	copts := (*C.struct_option)(C.calloc(C.size_t(len(longs)+1), C.size_t(unsafe.Sizeof(C.struct_option{}))))
	defer C.free(unsafe.Pointer(copts))
	ov := unsafe.Slice(copts, len(longs)+1)
	for i, l := range longs {
		hasArg := C.int(0)
		if l.hasArg {
			hasArg = 1
		}
		C.dp_set_option(&ov[i], cstr(l.name), hasArg, C.int(l.val))
	}
	cos := cstr(optstring)
	argc := C.int(min(len(argv), math.MaxInt32))
	C.dp_getopt_reset()
	var out []gotOption
	var last *string
	for {
		var index, opt C.int
		c := C.dp_getopt_long(argc, cargv, cos, copts, &index, &opt)
		arg := C.dp_optarg()
		if c == -1 {
			if arg != nil {
				s := C.GoString(arg)
				last = &s
			}
			break
		}
		g := gotOption{c: int(c), index: int(index), optopt: int(opt)}
		if arg != nil {
			g.arg = C.GoString(arg)
		}
		out = append(out, g)
	}
	var rest []string
	for i := int(C.dp_optind()); i < len(argv); i++ {
		rest = append(rest, C.GoString(av[i]))
	}
	return out, rest, last
}
