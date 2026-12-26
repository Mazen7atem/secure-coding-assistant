"""What well-known functions do with the data they receive. Owner: Member 1.

The taint tracking uses these lists for every vulnerability type. `*.join` means a method
called `join` on any object.
"""

# The result contains the data that was passed in.
CARRIERS = frozenset(
    {
        # Python
        "str", "repr", "bytes", "bytearray", "format", "list", "tuple", "set", "dict", "sorted",
        "reversed", "enumerate", "zip", "map", "filter", "next", "iter", "min", "max",
        "json.loads", "json.dumps", "base64.b64decode", "base64.b64encode",
        "base64.urlsafe_b64decode", "urllib.parse.unquote", "urllib.parse.unquote_plus",
        "io.BytesIO", "io.StringIO", "os.fspath", "os.path.expanduser", "textwrap.dedent",
        "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath",
        # JavaScript
        "String", "decodeURIComponent", "decodeURI", "JSON.parse", "JSON.stringify",
        "Object.assign", "Array.from", "URLSearchParams", "URL",
        # C
        "strdup", "strndup", "strtok", "strchr", "strstr", "atoi", "atol", "strtol", "strtoul",
    }
)  # fmt: skip

# Like CARRIERS, but the data becomes part of a longer text.
TEXT_BUILDERS = frozenset(
    {"*.format", "*.join", "*.joinpath", "*.replace", "*.concat", "*.format_map", "*.substitute"}
)

# The result is a number, a yes/no answer or something else that cannot carry an attack.
CLEANERS = frozenset(
    {
        # Python
        "int", "float", "bool", "complex", "len", "sum", "round", "abs", "hash", "id", "ord", "any",
        "all", "range", "type", "isinstance", "issubclass", "hasattr", "callable", "print", "open",
        "uuid.UUID", "hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512",
        # JavaScript
        "Number", "parseInt", "parseFloat", "Boolean", "isNaN", "require",
        # C
        "strlen", "strnlen", "strcmp", "strncmp", "strcasecmp", "memcmp", "isdigit", "isalpha",
    }
)  # fmt: skip

# The arguments are added to the object: `parts.append(name)`.
ADDING_METHODS = frozenset(
    {"*.append", "*.extend", "*.insert", "*.add", "*.update", "*.push", "*.unshift"}
)

# C functions that write their later arguments into the first one.
COPY_FUNCTIONS = frozenset(
    {
        "strcpy", "strncpy", "strcat", "strncat", "strlcpy", "strlcat", "memcpy", "memmove",
        "stpcpy", "sprintf", "snprintf",
    }
)  # fmt: skip

# The program does not continue after these calls.
STOPPING_FUNCTIONS = frozenset(
    {"abort", "flask.abort", "exit", "quit", "_exit", "sys.exit", "os._exit", "process.exit"}
)

# If `name.isalnum()` is true, the text has no special characters, such as quotes or dots.
SAFE_TEXT_CHECKS = frozenset(
    {"*.isalnum", "*.isalpha", "*.isdigit", "*.isdecimal", "*.isnumeric", "*.isidentifier"}
)

# `ALLOWED.includes(x)` in JavaScript, like `x in ALLOWED` in Python.
MEMBERSHIP_METHODS = frozenset({"*.includes", "*.has"})
