ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim-trixie AS deps
WORKDIR /src
COPY pyproject.toml .
RUN python -c "import tomllib; p = tomllib.load(open('pyproject.toml', 'rb'))['project']; \
print('\n'.join(p['dependencies'] + p['optional-dependencies']['dev']))" > /requirements.txt \
    && pip install --no-cache-dir -r /requirements.txt

FROM deps AS verifiers
RUN apt-get update && apt-get install -y --no-install-recommends 64tass cc65 default-jre-headless \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:9ef752c12b25f64b55bafecfabf23dfc90a8216b1a293548b2147ed7c15f55a6 https://theweb.dk/KickAssembler/KickAssembler.zip /tmp/KickAssembler.zip
RUN python -c "from zipfile import ZipFile; ZipFile('/tmp/KickAssembler.zip').extract('KickAss.jar', '/opt')"

FROM verifiers AS test
ENV KICKASS_JAR=/opt/KickAss.jar
ENV OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2
COPY . .
RUN pip install --no-cache-dir --no-deps -e .
CMD ["./check.sh"]
