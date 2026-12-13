"""Disposable service configuration and independent observations for T11."""

import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TENANTS = ("a", "b")
CLIENT_ROLES = ("producer", "sink", "auditor")
KAFKA = "/opt/kafka/bin"
TOPIC = "vetomesh-{tenant}"
GROUP = "clickhouse-{tenant}"


def command(args, *, check=True, data=None, env=None, timeout=30):
    try:
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"{args[0]} exceeded {timeout} seconds") from None
    if check and result.returncode:
        # Output is only used for local fixtures. Avoid printing argv with credentials.
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr[-2400:].decode(errors='replace')}")
    return result


def eventually(probe, reason, *, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if result := probe():
                return result
        except TimeoutError:
            pass
        time.sleep(0.25)
    raise AssertionError(reason)


def write_json(path, value):
    path.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")


def create_ca(path):
    command(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "1", "-subj", f"/CN={path.name}", "-keyout", f"{path}.key", "-out", f"{path}.pem"])


def create_leaf(path, ca, usage):
    extension = path.with_suffix(".ext")
    extension.write_text(f"extendedKeyUsage={usage}\nsubjectAltName=IP:127.0.0.1\n", encoding="utf-8")
    command(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-subj", f"/CN={path.name}", "-keyout", f"{path}.key", "-out", f"{path}.csr"])
    command(["openssl", "x509", "-req", "-in", f"{path}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
             "-CAcreateserial", "-days", "1", "-extfile", str(extension), "-out", f"{path}.pem"])


def tls_context(ca, client=None, minimum=ssl.TLSVersion.TLSv1_3):
    context = ssl.create_default_context(cafile=f"{ca}.pem")
    context.minimum_version = minimum
    if client:
        context.load_cert_chain(f"{client}.pem", f"{client}.key")
    return context


class Pipeline:
    def __init__(self, path):
        self.path = path
        self.name = f"vetomesh-t11-{secrets.token_hex(5)}"
        self.passwords = {name: secrets.token_hex(18) for name in ("admin", *[
            f"{role}_{tenant}" for role in CLIENT_ROLES for tenant in TENANTS])}
        users = " ".join(f'user_{user}="{password}"' for user, password in self.passwords.items())
        local_env = os.environ.copy()
        for override in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            local_env.pop(override, None)
        self.env = {
            **local_env,
            "QA_DIR": str(path),
            "QA_CLUSTER_ID": base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("="),
            "QA_ADMIN_PASSWORD": self.passwords["admin"],
            "QA_KAFKA_JAAS": 'org.apache.kafka.common.security.plain.PlainLoginModule required '
                            f'username="admin" password="{self.passwords["admin"]}" {users};',
        }

    def compose(self, *args, **kwargs):
        return command(["docker", "--host", "unix:///var/run/docker.sock", "compose", "--project-name", self.name, "--file", str(HERE / "compose.yml"), *args],
                       env=self.env, **kwargs)

    def endpoint(self, service, port):
        endpoint = self.compose("port", service, str(port)).stdout.decode().strip()
        host, port = endpoint.split(":")
        assert host == "127.0.0.1", endpoint
        return int(port)

    def prepare(self):
        for component in ("kafka", "vector"):
            path = self.path / component
            path.mkdir()
            path.chmod(0o755)
        for user, password in self.passwords.items():
            properties = self.path / "kafka" / f"{user}.properties"
            properties.write_text(
                "security.protocol=SASL_PLAINTEXT\nsasl.mechanism=PLAIN\n"
                "sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required "
                f'username="{user}" password="{password}";\n', encoding="utf-8")
            properties.chmod(0o644)
        (self.path / "clickhouse.xml").write_text(
            "<clickhouse><max_server_memory_usage>644245094</max_server_memory_usage>"
            "<background_pool_size>8</background_pool_size>"
            "<merge_tree><number_of_free_entries_in_pool_to_execute_mutation>8</number_of_free_entries_in_pool_to_execute_mutation>"
            "<number_of_free_entries_in_pool_to_execute_optimize_entire_partition>8</number_of_free_entries_in_pool_to_execute_optimize_entire_partition>"
            "<number_of_free_entries_in_pool_to_lower_max_size_of_merge>8</number_of_free_entries_in_pool_to_lower_max_size_of_merge></merge_tree>"
            "</clickhouse>\n", encoding="utf-8")
        (self.path / "clickhouse.xml").chmod(0o644)
        for tenant in TENANTS:
            create_ca(self.path / f"vector-server-{tenant}")
            create_ca(self.path / f"vector-client-{tenant}")
            create_leaf(self.path / "vector" / f"server-{tenant}", self.path / f"vector-server-{tenant}", "serverAuth")
            create_leaf(self.path / f"exporter-{tenant}", self.path / f"vector-client-{tenant}", "clientAuth")
            (self.path / "vector" / f"clients-{tenant}.pem").write_bytes((self.path / f"vector-client-{tenant}.pem").read_bytes())
        write_json(self.path / "vector" / "vector.json", self.vector_config())
        # The host fixture parent stays private. Container UIDs differ on CI.
        for mounted in (self.path / "vector").iterdir():
            mounted.chmod(0o644)

    def kafka_options(self, user):
        return {"sasl": {"enabled": True, "mechanism": "PLAIN", "username": user, "password": self.passwords[user]}}

    def vector_config(self):
        sources = {"health_metrics": {"type": "internal_metrics", "scrape_interval_secs": 1}}
        transforms = {}
        sinks = {"metrics": {"type": "prometheus_exporter", "inputs": ["health_metrics"], "address": "127.0.0.1:9598"}}
        for index, tenant in enumerate(TENANTS, 9201):
            ingress, kafka_source, normalize = f"ingress_{tenant}", f"topic_{tenant}", f"to_row_{tenant}"
            ingress_scope, kafka_scope = f"ingress_scope_{tenant}", f"topic_scope_{tenant}"
            condition = f'''
                .vetomesh.stream.tenant_id == "tenant-{tenant}" &&
                .vetomesh.collector.producer.stream.TenantID == "tenant-{tenant}" &&
                .vetomesh.collector.destinationProfileID == "profile-{tenant}" &&
                .vetomesh.profile == "ecs-9.5-v1"
            '''
            sources[ingress] = {
                "type": "http_server", "address": f"0.0.0.0:{index}", "path": "/v1/events", "strict_path": True,
                "response_code": 202, "decoding": {"codec": "json"}, "framing": {"method": "bytes"}, "log_namespace": True,
                "tls": {"enabled": True, "verify_certificate": True, "ca_file": f"/qa/clients-{tenant}.pem",
                        "crt_file": f"/qa/server-{tenant}.pem", "key_file": f"/qa/server-{tenant}.key"},
            }
            transforms[ingress_scope] = {"type": "filter", "inputs": [ingress], "condition": condition}
            topic, group = TOPIC.format(tenant=tenant), GROUP.format(tenant=tenant)
            sinks[f"to_kafka_{tenant}"] = {
                "type": "kafka", "inputs": [ingress_scope], "bootstrap_servers": "kafka:9092", "topic": topic,
                "key_field": "vetomesh.collector.receipt.eventID", "encoding": {"codec": "json"},
                "acknowledgements": {"enabled": True}, "buffer": {"type": "disk", "max_size": 300_000_000, "when_full": "block"},
                "librdkafka_options": {"acks": "all", "enable.idempotence": "true", "message.timeout.ms": "120000"},
                **self.kafka_options(f"producer_{tenant}"),
            }
            sources[kafka_source] = {
                "type": "kafka", "bootstrap_servers": "kafka:9092", "topics": [topic], "group_id": group,
                "auto_offset_reset": "earliest", "decoding": {"codec": "json"}, "log_namespace": True,
                **self.kafka_options(f"sink_{tenant}"),
            }
            transforms[kafka_scope] = {"type": "filter", "inputs": [kafka_source], "condition": condition}
            transforms[normalize] = {"type": "remap", "inputs": [kafka_scope], "drop_on_error": False, "source": f"""
payload = encode_json(.)
. = {{
  "tenant_id": "tenant-{tenant}",
  "event_id": string!(.vetomesh.collector.receipt.eventID),
  "source_fact": string!(.vetomesh.collector.sourceFact),
  "envelope_digest": string!(.vetomesh.collector.receipt.digest),
  "source_digest": string!(.vetomesh.source.digest),
  "record_json": payload
}}
"""}
            sinks[f"to_clickhouse_{tenant}"] = {
                "type": "clickhouse", "inputs": [normalize], "endpoint": "http://clickhouse:8123", "database": f"tenant_{tenant}",
                "table": "records", "format": "json_each_row", "compression": "none",
                "batch": {"max_events": 1, "timeout_secs": 1}, "request": {"concurrency": 1, "retry_attempts": 20},
                "auth": {"strategy": "basic", "user": f"sink_{tenant}", "password": self.passwords[f"sink_{tenant}"]},
                "acknowledgements": {"enabled": True},
            }
        return {"data_dir": "/var/lib/vector", "sources": sources, "transforms": transforms, "sinks": sinks}

    def kafka(self, tool, user, *args, **kwargs):
        config_flag = {"kafka-console-consumer": "--consumer.config", "kafka-console-producer": "--producer.config"}.get(tool, "--command-config")
        broker_flag = "--bootstrap-server"
        return self.compose("exec", "-T", "kafka", f"{KAFKA}/{tool}.sh", broker_flag, "kafka:9092",
                            config_flag, f"/qa/{user}.properties", *args, **kwargs)

    def clickhouse(self, query, user="admin", **kwargs):
        login = "qa_admin" if user == "admin" else user
        return self.compose("exec", "-T", "clickhouse", "clickhouse-client", "--user", login, "--password", self.passwords[user],
                            "--multiquery", "--query", query, **kwargs)

    def postgres(self, query, **kwargs):
        return self.compose("exec", "-T", "response-db", "psql", "-XqAt", "-U", "postgres", "-d", "response_qa",
                            "-v", "ON_ERROR_STOP=1", data=query.encode(), **kwargs)

    def vector_metric(self, metric, component):
        raw = self.compose("exec", "-T", "vector", "bash", "-ec",
                           "exec 3<>/dev/tcp/127.0.0.1/9598; "
                           "printf 'GET /metrics HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3", check=False, timeout=8).stdout
        values = [float(line.rsplit("}", 1)[-1].split()[0]) for line in raw.decode().splitlines()
                  if line.startswith(f"vector_{metric}{{") and f'component_id="{component}"' in line]
        return sum(values)

    def provision(self):
        self.compose("up", "-d", "kafka", "clickhouse", "response-db", timeout=480)
        eventually(lambda: self.kafka("kafka-topics", "admin", "--list", check=False, timeout=10).returncode == 0, "Kafka did not start")
        eventually(lambda: self.clickhouse("SELECT 1", check=False, timeout=10).returncode == 0, "ClickHouse did not start")
        for tenant in TENANTS:
            topic, group = TOPIC.format(tenant=tenant), GROUP.format(tenant=tenant)
            self.kafka("kafka-topics", "admin", "--create", "--topic", topic, "--partitions", "1", "--replication-factor", "1",
                       "--config", "min.insync.replicas=1")
            self.kafka("kafka-acls", "admin", "--add", "--allow-principal", f"User:producer_{tenant}",
                       "--operation", "Write", "--operation", "Describe", "--topic", topic)
            self.kafka("kafka-acls", "admin", "--add", "--allow-principal", f"User:producer_{tenant}",
                       "--operation", "IdempotentWrite", "--cluster")
            self.kafka("kafka-acls", "admin", "--add", "--allow-principal", f"User:sink_{tenant}", "--consumer", "--topic", topic, "--group", group)
            self.kafka("kafka-acls", "admin", "--add", "--allow-principal", f"User:auditor_{tenant}", "--consumer",
                       "--topic", topic, "--group", f"audit-{tenant}")
            description = self.kafka("kafka-topics", "admin", "--describe", "--topic", topic).stdout.decode()
            assert "ReplicationFactor: 1" in description and "min.insync.replicas=1" in description, description
            self.clickhouse(f"""
                CREATE DATABASE tenant_{tenant};
                CREATE TABLE tenant_{tenant}.records (
                    tenant_id LowCardinality(String), event_id UUID, source_fact LowCardinality(String),
                    envelope_digest String, source_digest String, record_json String,
                    CONSTRAINT expected_tenant CHECK tenant_id = 'tenant-{tenant}'
                ) ENGINE = MergeTree ORDER BY (event_id) SETTINGS non_replicated_deduplication_window = 2;
                CREATE USER sink_{tenant} IDENTIFIED BY '{self.passwords[f"sink_{tenant}"]}'
                    SETTINGS async_insert = 0, insert_deduplicate = 1;
                CREATE USER auditor_{tenant} IDENTIFIED BY '{self.passwords[f"auditor_{tenant}"]}';
                GRANT INSERT ON tenant_{tenant}.records TO sink_{tenant};
                GRANT SELECT ON tenant_{tenant}.records TO auditor_{tenant};
            """)
        self.compose("up", "-d", "vector", timeout=480)

    def provision_reservations(self):
        eventually(lambda: self.postgres("SELECT 1;", check=False).returncode == 0, "response database did not start")
        self.postgres((ROOT / "internal/response/postgres.sql").read_text(encoding="utf-8"))
        password = secrets.token_hex(18)
        self.postgres(f"""
            CREATE ROLE reserve_a LOGIN PASSWORD '{password}';
            INSERT INTO vetomesh_response.tenant_logins
              SELECT oid,'tenant-a' FROM pg_catalog.pg_roles WHERE rolname='reserve_a';
            GRANT USAGE ON SCHEMA vetomesh_response TO reserve_a;
            GRANT EXECUTE ON FUNCTION vetomesh_response.authorized_tenant() TO reserve_a;
            GRANT SELECT ON vetomesh_response.reservations TO reserve_a;
            GRANT INSERT (tenant_id,originating_transaction_id,binding_id,action,request_digest,plan_digest)
              ON vetomesh_response.reservations TO reserve_a;
        """)
        return f"postgres://reserve_a:{password}@127.0.0.1:{self.endpoint('response-db', 5432)}/response_qa?sslmode=disable"

    def close(self):
        result = self.compose("down", "--volumes", "--remove-orphans", check=False, timeout=60)
        if result.returncode:
            raise RuntimeError(f"could not remove disposable Compose project {self.name}")
