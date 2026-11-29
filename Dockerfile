FROM rust:1-slim AS core
WORKDIR /src
COPY core core
RUN cd core && cargo build --release

FROM python:3.12-slim
WORKDIR /app
COPY pycapmap.py ./
COPY py_func py_func
COPY database database
COPY --from=core /src/core/target/release/pycapmap-core core/target/release/pycapmap-core
ENV PYCAPMAP_CACHE=/cache PYTHONUNBUFFERED=1
VOLUME ["/data", "/cache"]
EXPOSE 8080
ENTRYPOINT ["python", "pycapmap.py", "--host", "0.0.0.0", "--port", "8080", "--no-browser", "--dir", "/data"]
