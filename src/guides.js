export function renderDockerGuide() {
  return `
  <section class="panel read-col">
    <span class="eyebrow">Docker hardening guide</span>
    <h1>Dockerfile & Docker Compose security guide</h1>
    <p class="lede">Harden container builds and runtime definitions by removing root execution, avoiding privileged containers, eliminating docker.sock exposure, preventing secret leakage, and pinning images and dependencies for supply-chain integrity.</p>
    <h2>Run as a non-root user</h2>
    <p>Set <code>USER</code> explicitly in Dockerfiles and avoid UID 0 at runtime. Root inside a container still amplifies breakout impact, host-path mount abuse, and lateral movement when combined with kernel or runtime weaknesses.</p>
    <h2>Avoid privileged containers and host namespace sharing</h2>
    <p><code>privileged: true</code>, <code>network_mode: host</code>, <code>pid: host</code>, and <code>ipc: host</code> remove core isolation boundaries. Keep Linux capabilities minimal and do not disable seccomp or AppArmor confinement unless there is a tightly reviewed operational need.</p>
    <h2>Never mount docker.sock into untrusted workloads</h2>
    <p>Mounting <code>/var/run/docker.sock</code> effectively grants container-management control over the host. Treat it as equivalent to broad administrative access for most deployments.</p>
    <h2>Prevent secret leakage in images and Compose files</h2>
    <p>Do not bake tokens, passwords, API keys, or private keys into <code>ENV</code>, <code>ARG</code>, <code>LABEL</code>, or Compose environment blocks. Use dedicated secret stores, runtime injection, and short-lived credentials instead.</p>
    <h2>Pin images and harden the supply chain</h2>
    <p>Avoid mutable tags like <code>latest</code>. Prefer immutable digests, verify upstream provenance, minimize broad <code>COPY . .</code> patterns, and review remote download steps such as <code>curl | sh</code> for integrity and authenticity controls.</p>
    <h2>Operational hardening checklist</h2>
    <p>Use minimal base images, add <code>HEALTHCHECK</code>, set absolute <code>WORKDIR</code> paths, avoid dangerous exposed ports, enable reproducible builds, and keep CI policies scanning Dockerfiles and Compose artifacts continuously.</p>
    <div class="actions" style="margin-top:20px"><a class="cta" href="/docker">Scan a Dockerfile or docker-compose.yml</a></div>
  </section>`;
}
