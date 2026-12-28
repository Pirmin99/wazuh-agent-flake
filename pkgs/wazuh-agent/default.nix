# pkgs/wazuh-agent/default.nix
{
  lib,
  stdenv,
  fetchFromGitHub,
  fetchurl,
  cmake,
  perl,
  python3,
  automake,
  autoconf,
  libtool,
  makeWrapper,
  zlib,
  pkg-config,
  expat,
  clang,
  elfutils,
  patchelf,
}:

let
  # Version, dependency refs and hashes live in deps.json; regenerate it with
  # scripts/update-deps.sh (or: nix run .#update) on a version bump.
  pins = lib.importJSON ./deps.json;
  inherit (pins) version;

  # Since 5.0.0 every dependency has its own content-addressed ref in
  # upstream's src/deps.lock.mk instead of one DEPS_VERSION for all of them.
  # preBuild asserts that deps.json still matches that file.
  externalDeps = lib.mapAttrs (
    name: dep:
    fetchurl {
      url = "https://packages.wazuh.com/deps/pool/${dep.ref}/sources/${name}.tar.gz";
      inherit (dep) hash;
    }
  ) pins.deps;

  # libbpf-bootstrap is the one dependency without a source tarball: upstream
  # publishes only prebuilt modern.bpf.o and libbpf.so, made by
  # packages/externals/ebpf/build_ebpf.sh. We build both from source instead,
  # with the pins of that script; preBuild asserts they have not moved.
  libbpfTag = "v1.7.0";
  vmlinuxCommit = "c32912840154a82205530cd6d498b346ac73a6d1";

  libbpfSrc = fetchFromGitHub {
    owner = "libbpf";
    repo = "libbpf";
    rev = libbpfTag;
    hash = "sha256-F92msxkYp4yZA3qUoSwS5GKUhcEO6DrYNln7w6U+jt0=";
  };

  vmlinuxSrc = fetchFromGitHub {
    owner = "libbpf";
    repo = "vmlinux.h";
    rev = vmlinuxCommit;
    hash = "sha256-LFrXrF3nf93UG16JeI9Mov1AOrdcTzwfxHM0JzDM4zY=";
  };

  # "make deps" also downloads index templates, which are compiled into
  # libschema_validator.so. Without them the build merely warns, and the agent
  # sends inventory data unchecked.
  indexerPluginsSrc = fetchFromGitHub {
    owner = "wazuh";
    repo = "wazuh-indexer-plugins";
    rev = "v${version}";
    hash = pins.indexerPluginsHash;
  };

  # The daemons and command-line tools of the agent.
  binaries = [
    "wazuh-agentd"
    "wazuh-logcollector"
    "wazuh-modulesd"
    "wazuh-execd"
    "wazuh-syscheckd"
    "wazuh-agent-auth"
    "manage_agents"
  ];

  # Shared libraries upstream's installer ships for the agent
  # (InstallCommon in src/init/inst-functions.sh).
  libraries = [
    "libwazuhext.so"
    "libdbsync.so"
    "libagent_sync_protocol.so"
    "libagent_metadata.so"
    "libhttps_client.so"
    "libschema_validator.so"
    "libsysinfo.so"
    "libfimdb.so"
    "libfimebpf.so"
    "libsyscollector.so"
    "libsca.so"
    "libagent_info.so"
  ];

  activeResponses = [
    "block-ip"
    "disable-account"
  ];
in
stdenv.mkDerivation {
  pname = "wazuh-agent";
  inherit version;

  src = fetchFromGitHub {
    owner = "wazuh";
    repo = "wazuh";
    rev = "v${version}";
    hash = pins.srcHash;
    fetchSubmodules = true;
  };

  dontConfigure = true;

  nativeBuildInputs = [
    cmake
    perl
    # Only for the configure script of the bundled audit-userspace.
    python3
    automake
    autoconf
    libtool
    makeWrapper
    pkg-config
    patchelf
  ];

  buildInputs = [
    # Runtime dependencies of the libbpf.so we ship.
    elfutils
    zlib
    # Only for the configure script of the bundled dbus.
    expat
  ];

  postUnpack = ''
    ${lib.concatStrings (
      lib.mapAttrsToList (name: drv: ''
        echo "Extracting ${name}..."
        mkdir -p source/src/external/${name}
        tar -xf ${drv} -C source/src/external/${name} --strip-components=1
      '') externalDeps
    )}
    chmod -R u+w source/src/external
  '';

  postPatch = ''
    patchShebangs src/external/openssl/Configure

    # autoreconf --install leaves INSTALL as a symlink into automake's
    # read-only store path, and cp would write through it.
    substituteInPlace src/external/audit-userspace/autogen.sh \
      --replace-fail 'cp INSTALL.tmp INSTALL' 'cp --remove-destination INSTALL.tmp INSTALL'

    # Berkeley DB declares its callbacks as "int (*)()", which means "no
    # arguments" in C23, the default since GCC 15.
    substituteInPlace src/external/CMakeLists.txt \
      --replace-fail '-E env ''${DEPS_CFLAGS_ENV} CPPFLAGS=-fPIC' \
      '-E env "CFLAGS=-O2 -std=gnu17" CPPFLAGS=-fPIC'

    # Downloads cpp-httplib at configure time when it is missing, but only the
    # manager and the submodule's own tests use it.
    substituteInPlace src/shared_modules/http-request/CMakeLists.txt \
      --replace-fail 'set(EXTERNAL_RES nlohmann googletest benchmark cpp-httplib)' \
      'set(EXTERNAL_RES nlohmann googletest benchmark)'

    # wazuh-control finds the installation from its own path. Here that is the
    # read-only store, so let WAZUH_AGENT_HOME (which the daemons honour
    # natively) win; $WAZUH_AGENT_HOME/bin holds links to the store binaries.
    substituteInPlace src/init/wazuh-client.sh \
      --replace-fail 'LOCAL=`dirname $0`;' \
      'if [ -n "$WAZUH_AGENT_HOME" ]; then LOCAL="$WAZUH_AGENT_HOME/bin"; else LOCAL=`dirname $0`; fi'
  '';

  preBuild = ''
    # ── deps.json must describe exactly what this release builds against ────
    make -s -C src print-EXTERNAL_RES TARGET=agent 2>/dev/null \
      | tr ' ' '\n' | grep -v '^libbpf-bootstrap$' | sort > expected-names
    printf '%s\n' ${lib.escapeShellArgs (lib.attrNames pins.deps)} | sort > pinned-names
    diff -u expected-names pinned-names \
      || { echo "ERROR: dependency list changed upstream; run scripts/update-deps.sh"; exit 1; }
    ${lib.concatStrings (
      lib.mapAttrsToList (name: dep: ''
        grep -qxF 'DEP_REF_${name} := ${dep.ref}' src/deps.lock.mk \
          || { echo "ERROR: ${name} is not at ${dep.ref} upstream; run scripts/update-deps.sh"; exit 1; }
      '') pins.deps
    )}
    grep -qxF 'LIBBPF_TAG="${libbpfTag}"' packages/externals/ebpf/build_ebpf.sh \
      || { echo "ERROR: upstream moved libbpf off ${libbpfTag}; update libbpfTag/libbpfSrc"; exit 1; }
    grep -qxF 'VMLINUX_H_COMMIT="${vmlinuxCommit}"' packages/externals/ebpf/build_ebpf.sh \
      || { echo "ERROR: upstream moved vmlinux.h off ${vmlinuxCommit}; update vmlinuxCommit/vmlinuxSrc"; exit 1; }

    # ── Index templates for libschema_validator.so ──────────────────────────
    mkdir -p src/external/indexer-plugins
    templates=$(make -s -C src print-INDEXER_TEMPLATES_STATES TARGET=agent 2>/dev/null)
    test -n "$templates" || { echo "ERROR: no INDEXER_TEMPLATES_STATES in src/Makefile"; exit 1; }
    for template in $templates; do
      cp ${indexerPluginsSrc}/plugins/setup/src/main/resources/templates/states/$template \
        src/external/indexer-plugins/
    done

    # ── eBPF whodata, following packages/externals/ebpf/build_ebpf.sh ───────
    # Placed where upstream's prebuilt tarball would put them.
    ebpfOut=$PWD/src/external/libbpf-bootstrap/build
    mkdir -p $ebpfOut/libbpf bpf-headers
    cp -r ${libbpfSrc} libbpf-src
    chmod -R u+w libbpf-src
    make -C libbpf-src/src -j$NIX_BUILD_CORES libbpf.so
    cp -L libbpf-src/src/libbpf.so $ebpfOut/libbpf/libbpf.so
    ln -s $PWD/libbpf-src/src bpf-headers/bpf
    # Unwrapped clang: the wrapper injects host hardening and include flags,
    # which make no sense for "-target bpf".
    ${clang.cc}/bin/clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
      -ffile-prefix-map=$PWD=/wazuh \
      -ffile-prefix-map=${vmlinuxSrc}=/vmlinux \
      -I${vmlinuxSrc}/include/x86 -Ibpf-headers \
      -Ilibbpf-src/include -Ilibbpf-src/include/uapi \
      -c src/syscheckd/src/ebpf/src/modern.bpf.c -o $ebpfOut/modern.bpf.o
  '';

  # CPPLIBDEPS lists the toolchain's libstdc++/libgcc_s, which upstream copies
  # next to the agent for old distributions. The store paths serve that here.
  buildPhase = ''
    runHook preBuild
    make -C src TARGET=agent CPPLIBDEPS= -j$NIX_BUILD_CORES
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    INST=$out/opt/wazuh-agent
    mkdir -p $INST/{bin,lib,etc,ruleset,active-response/bin,queue/syscollector}

    # install(1) without "|| true": a missing file means the build silently
    # produced a broken agent.
    for bin in ${toString binaries}; do
      install -m 0755 src/build/bin/$bin $INST/bin/$bin
    done
    for lib in ${toString libraries}; do
      install -m 0755 src/build/lib/$lib $INST/lib/$lib
    done
    for ar in ${toString activeResponses}; do
      install -m 0755 src/build/bin/$ar $INST/active-response/bin/$ar
    done

    # A library that upstream adds must not go missing unnoticed.
    for lib in src/build/lib/*.so; do
      test -e $INST/lib/$(basename $lib) \
        || { echo "ERROR: $lib was built but is not in the libraries list"; exit 1; }
    done

    # eBPF whodata: wazuh-syscheckd opens lib/modern.bpf.o relative to its
    # home, libfimebpf.so dlopens libbpf.so by name.
    install -m 0644 src/external/libbpf-bootstrap/build/modern.bpf.o $INST/lib/modern.bpf.o
    install -m 0755 src/external/libbpf-bootstrap/build/libbpf/libbpf.so $INST/lib/libbpf.so

    # Replace the rpath wholesale: the libraries carry build-tree entries.
    for f in $INST/lib/*.so $INST/bin/* $INST/active-response/bin/*; do
      patchelf --set-rpath "$INST/lib:${
        lib.makeLibraryPath [
          stdenv.cc.cc.lib
          elfutils
          zlib
        ]
      }" $f
    done

    install -m 0755 src/init/wazuh-client.sh $INST/bin/wazuh-control

    install -m 0644 VERSION.json $INST/VERSION.json
    install -m 0644 etc/internal_options.conf $INST/etc/internal_options.conf
    install -m 0644 etc/local_internal_options.conf $INST/etc/local_internal_options.conf
    install -m 0644 etc/wpk_root.pem $INST/etc/wpk_root.pem
    install -m 0644 etc/ossec-agent.conf $INST/etc/ossec.conf.template
    install -m 0644 src/wazuh_modules/syscollector/norm_config.json \
      $INST/queue/syscollector/norm_config.json
    cp -r ruleset/sca $INST/ruleset/sca

    for bin in wazuh-agentd wazuh-control wazuh-agent-auth; do
      makeWrapper $INST/bin/$bin $out/bin/$bin \
        --set-default WAZUH_AGENT_HOME /var/lib/wazuh-agent
    done

    runHook postInstall
  '';

  # libfimebpf.so only dlopens libbpf.so, so the linker-level view that
  # --shrink-rpath works from would drop entries that are needed at runtime.
  dontPatchELF = true;

  # Not in the default list because of the opt/ prefix. The debug info would
  # keep the compiler and -dev outputs in the runtime closure. The BPF object
  # stays untouched: libbpf needs its BTF sections.
  stripDebugList = [
    "opt/wazuh-agent/bin"
    "opt/wazuh-agent/lib"
    "opt/wazuh-agent/active-response/bin"
  ];
  stripExclude = [ "*.bpf.o" ];
  disallowedReferences = [
    stdenv.cc.cc
    vmlinuxSrc
  ];

  meta = {
    description = "Wazuh open-source security agent (XDR/SIEM endpoint component)";
    homepage = "https://wazuh.com";
    license = lib.licenses.gpl2Only;
    mainProgram = "wazuh-control";
    platforms = [ "x86_64-linux" ];
    maintainers = [ ];
  };
}
