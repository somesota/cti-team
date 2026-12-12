# The sandbox image: the developer's Python and the static tools of a first look, in one image.
# - every library of requirements.txt installed, and the same wheels kept in /wheels so a module's own
#   .venv can be built later with the network off;
# - the extraction and inspection tools of the system (7z, innoextract, cabextract, msitools, upx...).
# Built by `cti-team sandbox build`, which prepares the context: requirements.txt and constraints.txt
# without the pefile line, and the real pefile pin as a build argument (malduck pins an old pefile; the
# pipeline image overrides it the same way).
# The build is the only moment with network access, and it never sees a sample.
ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim

ARG PEFILE
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      7zip innoextract cabextract msitools unzip unar upx-ucl file binutils xxd osslsigncode \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt constraints.txt /build/

RUN pip wheel --wheel-dir /wheels -r /build/requirements.txt -c /build/constraints.txt \
 && pip wheel --wheel-dir /wheels --no-deps "${PEFILE}" \
 && pip install --no-index --find-links /wheels -r /build/requirements.txt -c /build/constraints.txt \
 && pip install --no-index --find-links /wheels --no-deps "${PEFILE}" \
 && python -I -c "import capstone, cryptography, Crypto, Cryptodome, dnfile, elftools, lief, maco, malduck, numpy, pefile, yara, yara_x" \
 && python -I -c "import oletools.olevba, LnkParse3, autoit_ripper, PyInstaller.archive.readers, xdis" \
 && pip freeze > /build/installed.txt

# Runs as the analyst's own user (set at run time), on a read-only root: nothing to own here.
WORKDIR /tmp
CMD ["python", "-I", "-c", "print(open('/build/installed.txt').read(), end='')"]
