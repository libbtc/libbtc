#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Builds the website with the documentation, and checks it. See doc/code-style.md

Usage: docs.py                   update the snippets in the guides, check everything and build the website
       docs.py --check           the same, but fail if a snippet isn't up to date. This is what CI does
       docs.py --version         print the version of Doxygen that CI uses
       docs.py --filter <file>   used by Doxygen: print a guide or a header with the links for the website

Needs Doxygen, set DOXYGEN to use a program that isn't in the PATH. The website is in build/docs/html.
"""

import glob, html.parser, os, posixpath, re, shutil, subprocess, sys, urllib.parse
import xml.etree.ElementTree as ET

# Another version can have other warnings. CI has the checksum of its file, see .github/workflows/docs.yml
DOXYGEN_VERSION = "1.18.0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT = "build/docs"
GITHUB = "https://github.com/libbtc/libbtc/"
# with the name on the website
HEADERS = {"core": "include/btc", "net": "net/include/btc", "wallet": "wallet/include/btc"}

# only at the start of a line, so that an indented block can explain it
SNIPPET = re.compile(r"(^<!-- snippet: (\S+)(?: (\S+))? -->\n```\w*\n)(.*?)(^```$)", re.DOTALL | re.MULTILINE)
LINK = re.compile(r"(\]\()([^)\s]+)(\))")
IMAGE = re.compile(r'(<img src=")([^"]+)(")')
CODE_SPAN = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")

errors = []


def error(file, text, line=None):
    errors.append("%s: %s" % (file if line is None else "%s:%d" % (file, line), text))


def read(file):
    with open(file, encoding="utf-8", newline="") as f:
        return f.read()


def find(pattern):
    """without the copies like "taproot 2.md" that the file syncing of macOS makes"""
    return sorted(file for file in glob.glob(pattern) if " " not in file)


def pages():
    """the Markdown files that are on the website"""
    return ["README.md"] + find("doc/*.md")


def headers():
    return [file for directory in HEADERS.values() for file in find(directory + "/*.h")]


def is_external(link):
    return re.match(r"[a-z]+:|//", link) is not None


# ---- snippets ----


def get_snippet(file, name):
    """the lines between two comments with [name], or the complete file"""
    lines = read(file).splitlines(keepends=True)
    if name is None:
        return "".join(lines)
    marks = [i for i, line in enumerate(lines) if line.strip() == "/* [%s] */" % name]
    if len(marks) != 2:
        raise ValueError("%s needs /* [%s] */ exactly twice, before and after the snippet" % (file, name))
    lines = lines[marks[0] + 1:marks[1]]
    indent = min((len(line) - len(line.lstrip()) for line in lines if line.strip()), default=0)
    return "".join(line[indent:] if line.strip() else "\n" for line in lines)


def update_snippets(file, check):
    text = read(file)

    def replace(match):
        try:
            code = get_snippet(match[2], match[3])
        except (OSError, ValueError) as e:
            error(file, str(e))
            return match[0]
        if check and code != match[4]:
            error(file, "the snippet %s %s isn't up to date, run contrib/docs.py" % (match[2], match[3] or ""))
        return match[1] + code + match[5]

    new_text, count = SNIPPET.subn(replace, text)
    if count != len(re.findall(r"^<!-- snippet:", text, re.MULTILINE)):
        error(file, "a code block has to follow directly after each <!-- snippet: ... -->")
    if new_text != text and not check:
        with open(file, "w", encoding="utf-8", newline="") as f:
            f.write(new_text)
        print("updated the snippets in " + file)


# ---- links ----


def text_lines(text):
    """all lines that aren't in a code block, with their number"""
    fence = None
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        mark = re.match(r"\s*(```+|~~~+)", line)
        if fence is None and mark:
            fence = mark[1]
        elif fence is not None and line.strip() == fence:
            fence = None
        elif fence is None:
            yield number, line


def replace_links(line, function):
    """replaces the target of each link with the result of the function, but not inside of `code`"""
    spans = [match.span() for match in CODE_SPAN.finditer(line)]

    def replace(match):
        if any(start < match.start() < end for start, end in spans):
            return match[0]
        return match[1] + function(match[2]) + match[3]

    return IMAGE.sub(replace, LINK.sub(replace, line))


def get_anchors(file, cache={}):
    """the anchors that GitHub makes from the titles"""
    if file not in cache:
        anchors = cache[file] = set()
        previous = ""
        for _, line in text_lines(read(file)):
            title = re.match(r"#+\s+(.*?)\s*#*$", line)
            title = title[1] if title else previous if re.match(r"(=+|-+)\s*$", line) else ""
            previous = line.strip()
            if title:
                title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title) # only the text of a link
                anchor = name = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
                number = 0
                while anchor in anchors:
                    number += 1
                    anchor = "%s-%d" % (name, number)
                anchors.add(anchor)
    return cache[file]


def resolve(file, link):
    """the path in the repository and the anchor"""
    path, _, anchor = link.partition("#")
    path = urllib.parse.unquote(path)
    return posixpath.normpath(posixpath.join(posixpath.dirname(file), path)) if path else file, anchor


def check_links(file, tracked):
    for number, line in text_lines(read(file)):

        def check(link):
            if not is_external(link):
                path, anchor = resolve(file, link)
                if path not in tracked:
                    error(file, "the link %s leads to nothing in the repository" % link, number)
                elif anchor and path.endswith(".md") and anchor not in get_anchors(path):
                    error(file, "there is no section for the link " + link, number)
            return link

        replace_links(line, check)


def filter_header(text):
    """Doxygen only makes a link from the name of a constant with a # in front, and then reports it if it is wrong"""

    def convert(match):
        return re.sub(r"(?<![\w`#])BTC_[A-Z0-9_]+\b(?!`)", r"#\g<0>", match[0])

    return re.sub(r"//!.*", convert, text)


def filter_page(file, text):
    """The website only has the guides and the reference. All other links have to go to GitHub"""

    def convert(link):
        if is_external(link):
            return link
        path, anchor = resolve(file, link)
        if path in pages():
            return link
        if path in headers():
            return "@ref " + posixpath.basename(path)
        if path.startswith("doc/theme/") and path.endswith(".png"):
            return posixpath.basename(path) # an image, HTML_EXTRA_FILES copies it
        kind = "tree/master/" if os.path.isdir(path) else "blob/master/"
        return GITHUB + kind + path + ("#" + anchor if anchor else "")

    lines = text.splitlines(keepends=True)
    for number, line in text_lines(text):
        lines[number - 1] = replace_links(line, convert)
    if file.startswith("doc/") and lines[0].startswith("# "):
        # doc/taproot.md becomes taproot.html, otherwise Doxygen invents a name
        lines[0] = "%s {#%s}\n" % (lines[0].rstrip(), posixpath.basename(file)[:-3])
    return "".join(lines)


def print_filtered(file):
    file = os.path.relpath(os.path.abspath(file), ROOT).replace(os.sep, "/")
    text = read(file)
    sys.stdout.buffer.write((filter_page(file, text) if file.endswith(".md") else filter_header(text)).encode())


# ---- the website ----


def build(doxygen):
    version = ".".join(re.findall(r"^#define BTC_VERSION_\w+ (\d+)$", read("include/btc/btc.h"), re.MULTILINE))
    commit = subprocess.run(["git", "rev-parse", "--short=8", "HEAD"], capture_output=True, text=True).stdout.strip()
    settings = """
        @INCLUDE = doc/Doxyfile
        PROJECT_NUMBER = "%s (%s)"
        OUTPUT_DIRECTORY = %s
        GENERATE_TAGFILE = %s/libbtc.tag
    """ % (version, commit, OUTPUT, OUTPUT)
    # Doxygen 1.18.0 reads two bytes in front of a buffer for each guide. On macOS, this sometimes kills it, because the
    # memory there can be protected (doxygen/doxygen#12326, fixed after 1.18.0). Errors aren't repeated, they have an
    # exit code
    for _ in range(20):
        # otherwise the result of the last time would be checked if it stops early
        shutil.rmtree(OUTPUT, ignore_errors=True)
        os.makedirs(OUTPUT)
        result = subprocess.run([doxygen, "-"], input=settings, stderr=subprocess.PIPE, text=True)
        if result.returncode >= 0:
            break
    for line in result.stderr.splitlines():
        errors.append(line.replace(ROOT + "/", "")) # with WARN_AS_ERROR, these are errors
    if not os.path.exists(OUTPUT + "/libbtc.tag") or (result.returncode != 0 and not result.stderr):
        errors.append("Doxygen failed, the reference and the website weren't checked")


def name_directories():
    """Doxygen only shows the last part of a path, and that is "btc" for all directories with headers"""
    names = {os.path.basename(file): name for name, directory in HEADERS.items() for file in find(directory + "/*.h")}
    # in the list of all headers, the headers of a directory follow after it
    index = read(OUTPUT + "/html/files.html")
    directories = {page: names.get(header) for page, header in
                   re.findall(r'href="(dir_\w+\.html)"[^>]*>btc</a>.*?>(\w+\.h)</a>', index, re.DOTALL)}
    if sorted(directories.values(), key=str) != sorted(HEADERS):
        error("contrib/docs.py", "name_directories() doesn't understand files.html of this version of Doxygen")
        return
    for file in glob.glob(OUTPUT + "/html/*.html") + [OUTPUT + "/html/files_dup.js"]:
        text = new_text = read(file)
        for page, name in directories.items():
            new_text = re.sub(r'(href="%s"[^>]*>)btc<' % page, r"\g<1>%s<" % name, new_text)
            new_text = new_text.replace('"btc", "%s"' % page, '"%s", "%s"' % (name, page))
        # the path at the bottom of the page of a header
        new_text = re.sub(r'<b>btc</b>(</li><li class="navelem"><a [^>]*>(\w+\.h)</a>)',
                          lambda match: "<b>%s</b>%s" % (names[match[2]], match[1]), new_text)
        name = directories.get(os.path.basename(file))
        if name:
            new_text = new_text.replace("btc Directory Reference", name + " Directory Reference")
            new_text = new_text.replace("<b>btc</b>", "<b>%s</b>" % name)
        if new_text != text:
            with open(file, "w", encoding="utf-8", newline="") as f:
                f.write(new_text)


def check_reference():
    """Doxygen ignores a header without @file, and everything in it, without a warning"""
    found = {} # the names in each header
    in_topic = set()
    for compound in ET.parse(OUTPUT + "/libbtc.tag").getroot():
        if compound.get("kind") == "group":
            in_topic.update(file.text for file in compound.findall("file"))
        elif compound.get("kind") == "file":
            found[compound.findtext("name")] = {member.findtext("name") for member in compound.findall("member")}
    for file in headers():
        name = os.path.basename(file)
        if name not in found:
            error(file, "needs a comment with @file, and isn't in the reference without it")
            continue
        if name not in in_topic:
            error(file, "needs @ingroup and a topic of doc/reference.dox")
        text = read(file)
        # a function, an array or a variable. All of them are on one line
        names = re.findall(r"^(?:LIBBTC_API|static inline) [^;(\[]*?(\w+)(?:\(|\[|;)", text, re.MULTILINE)
        if len(names) != len(re.findall(r"^\s*(?:LIBBTC_API|static)\b", text, re.MULTILINE)):
            error(file, "docs.py doesn't understand all lines with LIBBTC_API or static")
        for missing in sorted(set(names) - found[name]):
            error(file, "%s isn't in the reference" % missing)


class LinkCollector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        self.links += [value for name, value in attrs if name in ("href", "src") and value]


def check_website():
    """every link inside of the website needs a target, also those that Doxygen makes"""
    for file in sorted(glob.glob(OUTPUT + "/html/*.html")):
        collector = LinkCollector()
        collector.feed(read(file))
        for link in set(collector.links):
            path = urllib.parse.unquote(link.partition("#")[0])
            if path and not is_external(link) and not os.path.exists(posixpath.join(OUTPUT, "html", path)):
                error(file, "the link %s leads to nothing" % link)


def check_lists():
    """a new page or example is easy to forget in the navigation"""
    layout = read("doc/theme/layout.xml")
    for file in find("doc/*.md"):
        if file not in layout:
            error(file, "isn't in doc/theme/layout.xml, the navigation of the website")
    reference = read("doc/reference.dox")
    for file in find("examples/*.c"):
        if "@example %s " % os.path.basename(file) not in " ".join(reference.split()) + " ":
            error(file, "needs an @example in doc/reference.dox")


def main(check):
    doxygen = os.environ.get("DOXYGEN", "doxygen")
    try:
        version = subprocess.run([doxygen, "--version"], capture_output=True, text=True).stdout.split(" ")[0].strip()
    except OSError:
        version = "none"
    if version != DOXYGEN_VERSION:
        # not an error, because a newer version is usually fine to look at the result
        print("CI uses Doxygen %s, found: %s" % (DOXYGEN_VERSION, version), file=sys.stderr)
        if version == "none":
            return 2

    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
    guides = sorted(set(file for file in tracked if file.endswith(".md") and not file.startswith("src/secp256k1/")
                        and os.path.exists(file)) | set(pages()))
    existing = set(tracked) | set(guides) | {parent for file in tracked for parent in parents(file)}
    for file in guides:
        update_snippets(file, check)
        check_links(file, existing)
    check_lists()
    build(doxygen)
    if os.path.exists(OUTPUT + "/libbtc.tag"):
        name_directories()
        check_reference()
        check_website()

    for text in errors:
        print("ERROR " + text, file=sys.stderr)
    if errors:
        print("%d errors" % len(errors), file=sys.stderr)
        return 1
    print("No errors. The website is in %s/html/index.html" % OUTPUT)
    return 0


def parents(file):
    while file:
        file = posixpath.dirname(file)
        yield file or "."


if __name__ == "__main__":
    os.chdir(ROOT)
    args = sys.argv[1:]
    if args == ["--version"]:
        print(DOXYGEN_VERSION)
    elif len(args) == 2 and args[0] == "--filter":
        print_filtered(args[1])
    elif args in ([], ["--check"]):
        sys.exit(main(bool(args)))
    else:
        sys.exit(__doc__)
