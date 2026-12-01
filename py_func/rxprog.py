"""A regular expression as a program the core can run.

Python parses the expression with its own parser; what comes out is turned into a short list of instructions
for a backtracking matcher (core/src/rx.rs) that tries things in the order Python's own matcher does, so that
both find the same matches.  ``compile(regex)`` returns the program, or None when the expression uses something
the core does not run (backreferences, lookbehind, atomic groups, possessive repeats, conditionals, locale):
then Python searches, as before.

The program, little endian:
    b"TRX1", u32 instructions, u32 loops, u32 sets, the sets (32 bytes each, bit v of byte v >> 3 for the
    value v), u32 length of the literals and the literals, then the instructions: one byte for what it is and
    a u32 for everything it needs.

     0 MATCH                                    the end of the expression
     1 BYTE c                                   this byte
     2 ANY                                      any byte
     3 SET i                                    a byte of set i
     4 LIT at, length                           these bytes of the literals
     5 AT kind                                  0 start, 1 start of a line, 2 end (or before a last newline),
                                                3 end of a line, 4 the very end, 5 word boundary, 6 not one
     6 SPLIT a, b                               go on at a; if that leads nowhere, at b
     7 JMP a
     8 REP1 what, value, least, most, greedy    a one-byte thing (1 BYTE, 2 ANY, 3 SET) some number of times
     9 LOOPINIT r                               a repeat of something longer begins: its count r starts at 0
    10 LOOP r, least, most, greedy, out         its head: another round (what follows), or out
    11 LOOPNEXT r, head                         a round is done
    12 LOOK negative, after                     what follows up to SUBMATCH must (not) match here; then go on at after
    13 SUBMATCH
"""

from __future__ import annotations

import re
import struct

try:
    import re._constants as _c
    import re._parser as _parser
except ImportError:                                          # before Python 3.11
    import sre_constants as _c
    import sre_parse as _parser

MATCH, BYTE, ANY, SET, LIT, AT, SPLIT, JMP, REP1, LOOPINIT, LOOP, LOOPNEXT, LOOK, SUBMATCH = range(14)
OPERANDS = (0, 1, 0, 1, 2, 1, 2, 1, 5, 1, 5, 2, 2, 0)
FOREVER = 0xFFFFFFFF
MAX_CODE = 20000               # instructions
MAX_DEPTH = 64                 # groups inside groups
_FLAGS = re.IGNORECASE | re.MULTILINE | re.DOTALL
_WORD = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz")
_CATEGORY = {
    "CATEGORY_DIGIT": (frozenset(b"0123456789"), False), "CATEGORY_NOT_DIGIT": (frozenset(b"0123456789"), True),
    "CATEGORY_SPACE": (frozenset(b" \t\n\r\f\v"), False), "CATEGORY_NOT_SPACE": (frozenset(b" \t\n\r\f\v"), True),
    "CATEGORY_WORD": (_WORD, False), "CATEGORY_NOT_WORD": (_WORD, True),
}
_AT = {"AT_BEGINNING": 0, "AT_BEGINNING_STRING": 0, "AT_BEGINNING_LINE": 1, "AT_END": 2, "AT_END_LINE": 3,
       "AT_END_STRING": 4, "AT_BOUNDARY": 5, "AT_NON_BOUNDARY": 6}


class _No(Exception):
    """The expression has something the core does not run."""


def _lower(c):
    return c + 32 if 65 <= c <= 90 else c


def _cased(c):
    return 65 <= c <= 90 or 97 <= c <= 122


class _Build:
    def __init__(self):
        self.code = []
        self.sets = []
        self.lits = bytearray()
        self.run = bytearray()         # literal bytes not yet put into an instruction
        self.loops = 0

    # -- instructions

    def here(self):
        if self.run:
            if len(self.run) == 1:
                self.code.append([BYTE, self.run[0]])
            else:
                self.code.append([LIT, len(self.lits), len(self.run)])
                self.lits += self.run
            self.run = bytearray()
        if len(self.code) > MAX_CODE:
            raise _No()
        return len(self.code)

    def emit(self, *ins):
        self.here()
        self.code.append(list(ins))
        return len(self.code) - 1

    def one(self, what):
        """A one-byte thing: ("byte", c), ("any",) or ("set", the bytes it takes)."""
        if what[0] == "byte":
            self.run.append(what[1])
        elif what[0] == "any":
            self.emit(ANY)
        else:
            self.emit(SET, self.set(what[1]))

    def set(self, members):
        bits = bytearray(32)
        for v in members:
            bits[v >> 3] |= 1 << (v & 7)
        bits = bytes(bits)
        if bits not in self.sets:
            self.sets.append(bits)
        return self.sets.index(bits)

    # -- the parsed expression

    def single(self, items, flags, depth=0):
        """What ``items`` take if they are one one-byte thing, else None."""
        if len(items) != 1 or depth > MAX_DEPTH:
            return None
        op, av = items[0]
        name = str(op)
        if name == "SUBPATTERN":
            return self.single(av[3], (flags | av[1]) & ~av[2], depth + 1)
        if name == "LITERAL" or name == "NOT_LITERAL":
            if av > 255:
                raise _No()
            takes = {av, av ^ 32} if flags & re.IGNORECASE and _cased(av) else {av}
            if name == "NOT_LITERAL":
                takes = set(range(256)) - takes
        elif name == "ANY":
            takes = set(range(256)) if flags & re.DOTALL else set(range(256)) - {10}
        elif name == "IN":
            takes = self.members(av, flags)
        else:
            return None
        if len(takes) == 256:
            return ("any",)
        if len(takes) == 1:
            return ("byte", min(takes))
        return ("set", takes)

    @staticmethod
    def members(items, flags):
        """The bytes a class takes.  Without regard to case a byte is looked up by its lower-case form in the
        class's lower-case forms, as Python does it."""
        fold = _lower if flags & re.IGNORECASE else (lambda c: c)
        negate = False
        plain = set()
        tests = []
        for op, av in items:
            name = str(op)
            if name == "NEGATE":
                negate = True
            elif name == "LITERAL":
                if av > 255:
                    raise _No()
                plain.add(fold(av))
            elif name == "RANGE":
                if av[1] > 255:
                    raise _No()
                plain.update(fold(c) for c in range(av[0], av[1] + 1))
            elif name == "CATEGORY" and str(av) in _CATEGORY:
                tests.append(_CATEGORY[str(av)])
            else:
                raise _No()
        takes = set()
        for v in range(256):
            c = fold(v)
            if (c in plain or any((c in group) != inverse for group, inverse in tests)) != negate:
                takes.add(v)
        return takes

    def seq(self, items, flags, depth=0):
        if depth > MAX_DEPTH:
            raise _No()
        for op, av in items:
            name = str(op)
            what = self.single([(op, av)], flags)
            if what is not None:
                self.one(what)
            elif name == "SUBPATTERN":
                self.seq(av[3], (flags | av[1]) & ~av[2], depth + 1)
            elif name == "AT":
                kind = _AT.get(str(av))
                if kind is None:
                    raise _No()
                if flags & re.MULTILINE and str(av) in ("AT_BEGINNING", "AT_END"):
                    kind += 1
                self.emit(AT, kind)
            elif name == "BRANCH":
                ends = []
                for n, alt in enumerate(av[1]):
                    last = n == len(av[1]) - 1
                    if not last:
                        split = self.emit(SPLIT, 0, 0)
                        self.code[split][1] = self.here()
                    self.seq(alt, flags, depth + 1)
                    if not last:
                        ends.append(self.emit(JMP, 0))
                        self.code[split][2] = self.here()
                for jump in ends:
                    self.code[jump][1] = self.here()
            elif name == "MAX_REPEAT" or name == "MIN_REPEAT":
                least, most, body = av
                most = FOREVER if most == _c.MAXREPEAT else most
                if least > most or least >= FOREVER:
                    raise _No()
                greedy = int(name == "MAX_REPEAT")
                what = self.single(body, flags)
                if what is not None:
                    kind = {"byte": BYTE, "any": ANY, "set": SET}[what[0]]
                    value = what[1] if kind == BYTE else self.set(what[1]) if kind == SET else 0
                    self.emit(REP1, kind, value, least, most, greedy)
                    continue
                r = self.loops
                self.loops += 1
                self.emit(LOOPINIT, r)
                head = self.emit(LOOP, r, least, most, greedy, 0)
                self.seq(body, flags, depth + 1)
                self.emit(LOOPNEXT, r, head)
                self.code[head][5] = self.here()
            elif (name == "ASSERT" or name == "ASSERT_NOT") and av[0] == 1:
                look = self.emit(LOOK, int(name == "ASSERT_NOT"), 0)
                self.seq(av[1], flags, depth + 1)
                self.emit(SUBMATCH)
                self.code[look][2] = self.here()
            else:
                raise _No()                                  # backreferences, lookbehind, atomic groups, ...

    def pack(self):
        self.emit(MATCH)
        out = [b"TRX1", struct.pack("<III", len(self.code), self.loops, len(self.sets))] + self.sets
        out.append(struct.pack("<I", len(self.lits)) + bytes(self.lits))
        for ins in self.code:
            assert len(ins) == 1 + OPERANDS[ins[0]]
            out.append(bytes((ins[0],)) + struct.pack("<%dI" % (len(ins) - 1), *ins[1:]))
        return b"".join(out)


def compile(regex):
    """The program for a compiled bytes expression, or None when the core does not run all of it."""
    if not isinstance(regex.pattern, bytes) or regex.flags & ~(_FLAGS | re.VERBOSE | re.ASCII):
        return None
    try:
        tree = _parser.parse(regex.pattern, regex.flags)
        flags = tree.state.flags
        if flags & ~(_FLAGS | re.VERBOSE | re.ASCII):
            return None
        build = _Build()
        build.seq(tree, flags & _FLAGS)
        return build.pack()
    except (_No, RecursionError, ValueError, TypeError, IndexError, AttributeError, re.error):
        return None
