# Installing hitch

`hitch` requires:

    libev >= 4
    openssl (recent, >=1.0.0 recommended)

hitch currently works on Linux, OpenBSD, FreeBSD, and MacOSX.
It has been tested the most heavily on Linux/x86_64.

## Installing from a release tarball

Release tarballs (`hitch-X.Y.Z.tar.gz`) ship with a generated `configure`
script, the generated configuration parser and the man pages, so only a
compiler and the libraries are needed.

Install prerequisites on Debian based systems:

    $ sudo apt-get install build-essential libev-dev libssl-dev pkg-config

To build and install `hitch`:

    $ tar xzf hitch-X.Y.Z.tar.gz
    $ cd hitch-X.Y.Z
    $ ./configure
    $ make
    $ sudo make install

This will install Hitch to /usr/local/, unless you override the destination
with ./configure --prefix=/foo (as usual).

## Installing from git

Building from a git checkout additionally requires the autotools, a
lex/yacc implementation and `rst2man`.

Install prerequisites on Debian based systems:

    $ sudo apt-get install libev-dev libssl-dev automake python3-docutils flex bison pkg-config make

To install `hitch`:

    $ ./bootstrap
    $ make
    $ sudo make install

Note: ./bootstrap calls ./configure, and passes on its parameters, e.g.
./bootstrap --prefix=/foo.

## Optional: shared TLS session cache

The shared session cache (`shared-cache-*` options) is disabled by default.
Enabling it requires the [ebtree](https://github.com/haproxy/ebtree) library,
which must be cloned and built inside the hitch source tree before running
`configure` (or `bootstrap`) with `--enable-sessioncache`:

    $ git clone https://github.com/haproxy/ebtree src/ebtree
    $ make -C src/ebtree
    $ ./configure --enable-sessioncache
    $ make

ebtree is not needed for a regular build.


## Installing from packages

``FreeBSD``

From packages:

    $ pkg install hitch

From ports:

    $ cd /usr/ports/security/hitch && make install clean


## Init scripts

Initialization scripts to start hitch automatically can be found in the
[wiki](https://github.com/varnish/hitch/wiki).

