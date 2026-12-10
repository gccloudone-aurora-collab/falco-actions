# syntax=docker/dockerfile:1
# Stratoshark 1.0.0: build CLI tools and the Falco events dissector only.
FROM debian:trixie-slim AS build
ARG CAPTURE_SOURCE_COMMIT=f4f95f36ce2f7f397ff821878aecd209753e942f
ARG CAPTURE_LIBS_VERSION=0.26.1
ARG CAPTURE_LIBS_SHA256=4ded90e99fe0ecdd50d63395e8c9a2333cfe1d839dcf4fdbbcc2201cf44628f6
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl git cmake ninja-build pkg-config \
    clang-19 llvm-19 bpftool libbpf-dev libelf-dev zlib1g-dev \
    libtbb-dev libjsoncpp-dev libvalijson-dev libre2-dev uthash-dev \
    flex bison python3 python3-packaging libglib2.0-dev libgcrypt20-dev \
    libc-ares-dev libpcap-dev libpcre2-dev libspeexdsp-dev \
    qt6-base-dev qt6-svg-dev qt6-tools-dev qt6-tools-dev-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL "https://github.com/falcosecurity/libs/archive/refs/tags/${CAPTURE_LIBS_VERSION}.tar.gz" -o libs.tar.gz \
    && echo "${CAPTURE_LIBS_SHA256}  libs.tar.gz" | sha256sum -c - \
    && mkdir libs && tar -xzf libs.tar.gz -C libs --strip-components=1 \
    && cmake -S libs -B libs-build -G Ninja \
       -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
       -DCMAKE_INSTALL_LIBDIR=lib -DFALCOSECURITY_LIBS_VERSION="${CAPTURE_LIBS_VERSION}" \
       -DBUILD_SHARED_LIBS=ON -DUSE_BUNDLED_DEPS=OFF \
       -DCREATE_TEST_TARGETS=OFF -DBUILD_LIBSCAP_EXAMPLES=OFF \
       -DBUILD_LIBSINSP_EXAMPLES=OFF -DBUILD_LIBSCAP_MODERN_BPF=ON \
       -DENABLE_ENGINE_KMOD=OFF -DMODERN_CLANG_EXE=/usr/bin/clang-19 \
       -DMODERN_BPFTOOL_EXE=/usr/sbin/bpftool \
    && cmake --build libs-build --parallel 2 \
    && cmake --install libs-build && ldconfig
RUN git init wireshark && git -C wireshark remote add origin https://github.com/wireshark/wireshark.git \
    && git -C wireshark fetch --depth=1 origin "${CAPTURE_SOURCE_COMMIT}" \
    && git -C wireshark checkout --detach FETCH_HEAD \
    && test "$(git -C wireshark rev-parse HEAD)" = "${CAPTURE_SOURCE_COMMIT}" \
    && cmake -S wireshark -B ws-build -G Ninja \
       -DCMAKE_BUILD_TYPE=Release -DBUILD_wireshark=OFF -DBUILD_tshark=OFF \
       -DBUILD_stratoshark=ON -DBUILD_strato=ON -DBUILD_dumpcalls=ON \
       -DBUILD_falcodump=OFF -DBUILD_sshdig=OFF -DENABLE_LUA=OFF \
    && cmake --build ws-build --parallel 2 --target strato dumpcalls falco-events
# Collect runtime binaries, dissectors and their shared-library dependencies.
# Keep the build-tree layout so Strato can discover its Falco events plugin.
RUN mkdir -p /runtime/opt/capture /runtime/usr/local/lib \
    && cp -aL ws-build/run/. /runtime/opt/capture/ \
    && cp -a /usr/local/lib/*.so* /runtime/usr/local/lib/ \
    && find /runtime/opt/capture /usr/local/lib -type f \
       \( -name '*.so*' -o -name strato -o -name dumpcalls \) \
       -exec ldd {} \; > /tmp/ldd.txt \
    && awk '/=> \/|^\s*\// {for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' /tmp/ldd.txt \
       | sort -u | xargs -r -I '{}' cp --parents -L '{}' /runtime/ \
    && cp /src/wireshark/COPYING /runtime/opt/capture/COPYING

FROM debian:trixie-slim
LABEL org.opencontainers.image.title="Strato capture and analysis" \
      org.opencontainers.image.source="https://github.com/gccloudone-aurora-collab/falco-actions" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="GPL-2.0-or-later"
COPY --from=build /runtime/ /
ENV PATH="/opt/capture:/opt/capture/extcap/stratoshark:$PATH" \
    LD_LIBRARY_PATH="/opt/capture:/usr/local/lib" \
    STRATOSHARK_RUN_FROM_BUILD_DIRECTORY=1
STOPSIGNAL SIGINT
ENTRYPOINT ["strato"]
CMD ["--help"]
