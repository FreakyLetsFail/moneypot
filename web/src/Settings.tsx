import {
  useState,
  useEffect,
  type ReactNode,
  type ComponentProps,
} from "react";
import {
  ArrowDown,
  ArrowRight,
  BellRing,
  Building2,
  Check,
  ChevronRight,
  Cloud,
  Copy,
  Database,
  Download,
  FileKey2,
  HardDrive,
  LockKeyhole,
  Mail,
  MessageSquare,
  Network,
  Pencil,
  Plus,
  Radio,
  Route,
  Save,
  ScanEye,
  Server,
  Settings2,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import { Button } from "./components/ui/button";
import { Input } from "./components/ui/input";
import { Switch } from "./components/ui/switch";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "./components/ui/tabs";
import { api, messages, Modal } from "./common";
import type { Sensor, Snapshot } from "./types";
import {
  profiles,
  validReceiverPort,
  validLocalIP,
  validManagementPort,
  type Profile,
} from "./ports";
import "./settings.css";

type Zone = {
  site: string;
  name: string;
  networks: string;
  egress: string;
  proxy: string;
  private_ca: boolean;
  sensors: string[];
  windows: boolean;
  domains: string;
  suricata: boolean;
};
type Channel = "teams" | "email" | "push" | "ai";
type Plan = {
  revision: number;
  placement: "internal" | "cloud";
  receiver: string;
  receiver_port: number;
  dashboard: string;
  management: string;
  mtls: boolean;
  certificates: "auto" | "existing";
  zones: Zone[];
  networks: string;
  scanners: string;
  retention: number;
  paused: Channel[];
};
type Config = {
  plan: Plan;
  configured: Record<Channel, boolean>;
  caddy: string | null;
};
type Commit = (p: Plan) => Promise<void>;
const emptyZone: Zone = {
  site: "",
  name: "",
  networks: "",
  egress: "",
  proxy: "",
  private_ca: false,
  sensors: [],
  windows: false,
  domains: "",
  suricata: false,
};

function Field({
  label,
  hint,
  ...props
}: { label: string; hint?: ReactNode } & ComponentProps<"input">) {
  return (
    <label className="cfg-field">
      {label}
      <Input autoComplete="off" spellCheck={false} {...props} />
      {hint && <small>{hint}</small>}
    </label>
  );
}
function Toggle({
  title,
  help,
  on,
  change,
  disabled = false,
}: {
  title: string;
  help?: ReactNode;
  on: boolean;
  change: (on: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <div className="cfg-toggle">
      <div>
        <strong>{title}</strong>
        {help && <p>{help}</p>}
      </div>
      <Switch
        aria-label={title}
        checked={on}
        disabled={disabled}
        onCheckedChange={change}
      />
    </div>
  );
}
function Section({
  icon: Icon,
  title,
  children,
}: {
  icon: LucideIcon;
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="box cfg-section">
      <h2>
        <Icon size={18} />
        {title}
      </h2>
      {children}
    </section>
  );
}
function Code({ value, file }: { value: string; file?: string }) {
  const [status, set] = useState("");
  useEffect(() => set(""), [value]);
  function download() {
    const url = URL.createObjectURL(
      new Blob([value + "\n"], { type: "text/plain" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = file!;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  return (
    <div className="cfg-code">
      <pre>{value}</pre>
      <div className="row">
        <Button
          size="sm"
          type="button"
          variant="secondary"
          onClick={() =>
            navigator.clipboard
              .writeText(value)
              .then(() => set("Kopiert"))
              .catch(() => set("Bitte Text markieren und kopieren"))
          }
        >
          {status === "Kopiert" ? <Check size={14} /> : <Copy size={14} />}
          {status || "Kopieren"}
        </Button>
        {file && (
          <Button size="sm" type="button" onClick={download}>
            <Download size={15} />
            {file}
          </Button>
        )}
      </div>
    </div>
  );
}

function ZoneEditor({
  plan,
  index,
  sensors,
  save,
  close,
}: {
  plan: Plan;
  index: number;
  sensors: Sensor[];
  save: Commit;
  close: () => void;
}) {
  const [z, set] = useState(plan.zones[index] || emptyZone);
  const [confirm, remove] = useState(false),
    [error, fail] = useState(""),
    [busy, wait] = useState(false);
  const [dns, dnsOn] = useState(!!z.domains);
  const other = plan.zones.flatMap((item, i) =>
    i === index ? [] : item.sensors,
  );
  const choices = sensors.filter(
    (s) => !other.includes(s.id) && (!s.revoked || z.sensors.includes(s.id)),
  );
  const update = (patch: Partial<Zone>) => set({ ...z, ...patch });
  async function submit() {
    if (busy) return;
    wait(true);
    fail("");
    const zones = [...plan.zones];
    if (confirm) zones.splice(index, 1);
    else
      zones[index] = {
        ...z,
        site: z.site.trim(),
        name: z.name.trim(),
        proxy: z.proxy.trim(),
        domains: dns ? z.domains.trim() : "",
      };
    try {
      await save({ ...plan, zones });
      close();
    } catch (e) {
      fail(messages(e));
      wait(false);
    }
  }
  return (
    <Modal
      title={
        confirm
          ? "Zone entfernen"
          : plan.zones[index]
            ? "Zone bearbeiten"
            : "Zone hinzufügen"
      }
      close={() => !busy && close()}
    >
      <form
        className="cfg-zoneform"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {confirm ? (
          <p>
            Die Zuordnung für {z.site} · {z.name} und ihre zusätzlichen internen
            Netze entfallen. Sensoren bleiben registriert. Bereits installierte
            Dienste und vorhandene Ereignisse bleiben erhalten.
          </p>
        ) : (
          <>
            <div className="cfg-pair">
              <Field
                label="Standort"
                required
                maxLength={50}
                placeholder="Berlin"
                value={z.site}
                onChange={(e) => update({ site: e.target.value })}
              />
              <Field
                label="Zone"
                required
                maxLength={50}
                placeholder="Server-DMZ"
                value={z.name}
                onChange={(e) => update({ name: e.target.value })}
              />
            </div>
            <Field
              label="Interne Netze (CIDR)"
              required
              maxLength={1024}
              value={z.networks}
              onChange={(e) => update({ networks: e.target.value })}
              placeholder="10.42.20.0/24,10.42.21.0/24"
              hint="Diese Bereiche gelten im gesamten Hive als intern."
            />
            <Field
              label="Ausgangsadressen am Hive"
              value={z.egress}
              maxLength={1024}
              onChange={(e) => update({ egress: e.target.value })}
              placeholder="192.0.2.20"
              hint="Für Caddy die sichtbaren IPs von Proxy, NAT oder Sensor angeben."
            />
            <Field
              label="Proxy-URL (optional)"
              type="url"
              maxLength={280}
              value={z.proxy}
              onChange={(e) => update({ proxy: e.target.value })}
              placeholder="https://proxy.example.org:8443"
              hint={
                z.proxy.startsWith("http:")
                  ? "HTTP überträgt Proxy-Zugangsdaten ungeschützt. HTTPS bevorzugen."
                  : "Ohne Zugangsdaten. Leer lassen für eine direkte HTTPS-Verbindung."
              }
            />
            <Toggle
              title="Eigenes CA-Bundle"
              on={z.private_ca}
              change={(private_ca) => update({ private_ca })}
              help="Vertrauensanker für Hive und ggf. HTTPS-Proxy."
            />
            <div className="cfg-sub">Sensoren zuweisen</div>
            <div className="cfg-assign">
              {choices.map((s) => (
                <label key={s.id}>
                  <input
                    type="checkbox"
                    checked={z.sensors.includes(s.id)}
                    onChange={(e) =>
                      update({
                        sensors: e.target.checked
                          ? [...z.sensors, s.id]
                          : z.sensors.filter((id) => id !== s.id),
                      })
                    }
                  />
                  {s.name}
                  {s.revoked ? " · widerrufen" : ""}
                </label>
              ))}
              {!choices.length && (
                <p>
                  Kein freier Sensor. Du kannst die Zone vor der Registrierung
                  anlegen.
                </p>
              )}
            </div>
            <div className="cfg-sub">
              Passive Logquellen für die Installation
            </div>
            <Toggle
              title="Windows Security / AD"
              on={z.windows}
              change={(windows) => update({ windows })}
            />
            <Toggle
              title="Suricata EVE"
              on={z.suricata}
              change={(suricata) => update({ suricata })}
            />
            <Toggle title="Zeek DNS" on={dns} change={dnsOn} />
            {dns && (
              <Field
                label="DNS-Köder"
                placeholder="archiv.example.org"
                required
                maxLength={1024}
                value={z.domains}
                onChange={(e) => update({ domains: e.target.value })}
                hint="Nur exakte Namen, durch Kommas getrennt."
              />
            )}
          </>
        )}
        {error && <p role="alert">{error}</p>}
        <div className="cfg-actions">
          {!confirm && plan.zones[index] && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Zone entfernen"
              onClick={() => remove(true)}
            >
              <Trash2 size={16} />
            </Button>
          )}
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => (confirm ? remove(false) : close())}
          >
            Abbrechen
          </Button>
          <Button disabled={busy} variant={confirm ? "destructive" : "default"}>
            {confirm ? "Entfernen" : "Zone speichern"}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function receiverURL(plan: Plan) {
  const port = plan.receiver_port ?? 443;
  return "https://" + plan.receiver + (port === 443 ? "" : ":" + port);
}

function Install({
  z,
  plan,
  close,
}: {
  z: Zone;
  plan: Plan;
  close: () => void;
}) {
  const [ip, set] = useState("127.0.0.1");
  const [profile, selectProfile] = useState<Profile>("dedicated");
  const [moveSSH, setMoveSSH] = useState(false);
  const [managementIP, setManagementIP] = useState("");
  const [managementPort, setManagementPort] = useState(64295);
  const move = profile === "dedicated" && moveSSH;
  const error = !validLocalIP(ip, true)
    ? "Für die Köder ist nur Loopback oder eine private IPv4-Adresse zulässig."
    : move && !validLocalIP(managementIP, false)
      ? "Gib eine private IPv4-Adresse der Sensor-VM für den SSH-Zugang an."
      : move && !validManagementPort(managementPort, managementIP !== ip)
        ? "Für SSH einen Port von 1024 bis 65535 außer 3306 und 6379 wählen. Port 22 ist nur auf einer anderen IP möglich."
        : "";
  const command = [
    "sudo ./install-sensor.sh",
    "--hive " + receiverURL(plan),
    "--profile " + profile,
    "--bind " + ip,
    move &&
      "--move-ssh --management-ip " +
        managementIP +
        " --management-port " +
        managementPort,
    "--token-file /secure/sensor-token",
    z.proxy && "--proxy-file /secure/proxy-url",
    z.private_ca && "--ca /secure/ca-bundle.pem",
    plan.mtls && "--client-cert /secure/sensor.crt",
    plan.mtls && "--client-key /secure/sensor.key",
    z.windows && "--windows",
    z.suricata && "--suricata",
    z.domains && "--zeek --canary-domains " + z.domains,
  ]
    .filter(Boolean)
    .join(" " + String.fromCharCode(92, 10) + "  ");
  return (
    <Modal title={"Installation · " + z.name} close={close}>
      <div className="cfg-install stack">
        <p>
          Im Projektverzeichnis der Linux-VM ausführen. Empfänger und Dateien
          vor Ort prüfen. Unter <a href="#sensors">Sensoren</a> für jede VM
          einen eigenen Schlüssel anlegen und als{" "}
          <code>/secure/sensor-token</code> ablegen.
        </p>
        <fieldset className="cfg-profiles">
          <legend>Portprofil der Köder</legend>
          <div className="cfg-pair">
            {(["dedicated", "high"] as const).map((key) => (
              <label key={key}>
                <input
                  type="radio"
                  name="profile"
                  value={key}
                  checked={profile === key}
                  onChange={() => {
                    selectProfile(key);
                    setMoveSSH(false);
                  }}
                />
                <span>
                  {key === "dedicated" ? "Standardports" : "Hohe Ports"}
                </span>
                <small>{key} · TCP</small>
                <code>{Object.values(profiles[key]).join(" · ")}</code>
              </label>
            ))}
          </div>
          <p>SSH, Telnet, HTTP, MySQL und Redis in dieser Reihenfolge.</p>
        </fieldset>
        <Field
          label="Lokale IPv4-Adresse der Köder"
          value={ip}
          onChange={(e) => set(e.target.value)}
          hint="Mit Loopback testen. Eine private Adresse erst nach Prüfung der Netztrennung einsetzen."
        />
        {profile === "dedicated" && (
          <div className="cfg-ssh">
            <Toggle
              title="SSH-Verwaltung umstellen"
              on={move}
              change={setMoveSSH}
              help="Der SSH-Köder benötigt Port 22. Ist dieser belegt, wähle hohe Ports oder bestätige die Umstellung später im Installer."
            />
            {move && (
              <>
                <div className="cfg-pair">
                  <Field
                    label="Management-IP"
                    value={managementIP}
                    placeholder="10.42.99.5"
                    onChange={(e) => setManagementIP(e.target.value)}
                  />
                  <Field
                    label="Management-Port"
                    value={managementPort || ""}
                    type="number"
                    min={22}
                    max={65535}
                    onChange={(e) => setManagementPort(Number(e.target.value))}
                  />
                </div>
                <p>
                  Nur für den klassischen OpenSSH-Dienst ohne
                  Socket-Aktivierung. Vor der Umstellung Konsolenzugriff
                  sicherstellen und den neuen SSH-Port aus dem Verwaltungsnetz
                  freigeben. Die bestehende Sitzung offen lassen, bis der neue
                  Zugang geprüft ist.
                </p>
              </>
            )}
          </div>
        )}
        {error && <p role="alert">{error}</p>}
        {z.proxy && (
          <p>
            Der Proxy muss CONNECT zu{" "}
            <code>
              {plan.receiver}:{plan.receiver_port ?? 443}
            </code>{" "}
            erlauben. In <code>/secure/proxy-url</code> die folgende URL
            ablegen. Zugangsdaten nur lokal ergänzen.
          </p>
        )}
        {z.proxy && <Code value={z.proxy} />}
        {plan.mtls && (
          <p>
            Für mTLS ein vorhandenes Client-Zertifikat mit Kette und privatem
            PEM-Schlüssel dieser VM verwenden.
          </p>
        )}
        {z.private_ca && (
          <p>
            Das CA-Bundle ersetzt den Systemspeicher. Alle nötigen CAs für
            Empfänger und Proxy aufnehmen.
          </p>
        )}
        {!error && <Code value={command} />}
        {(z.domains || z.windows || z.suricata) && (
          <p>
            Die Exportdateien unter{" "}
            <code>/var/lib/moneypot-sensor/imports/</code> bereitstellen.{" "}
            {[
              z.windows && "windows/events.jsonl",
              z.suricata && "suricata/eve.jsonl",
              z.domains && "zeek/dns.jsonl",
            ]
              .filter(Boolean)
              .join(" · ")}
            . Fehlende Quellen lösen einen Alarm aus.
          </p>
        )}
      </div>
    </Modal>
  );
}

const amount = (count: number, one: string, many: string) =>
  count + " " + (count === 1 ? one : many);

function NetworkPlan({
  plan,
  sensors,
  save,
  go,
}: {
  plan: Plan;
  sensors: Sensor[];
  save: Commit;
  go: (v: string) => void;
}) {
  const [selected, select] = useState(0),
    [edit, setEdit] = useState<number>(),
    [install, show] = useState(false);
  const [filter, search] = useState("");
  const rows = plan.zones
    .map((zone, i) => ({
      zone,
      i,
      assigned: sensors.filter(
        (s) => zone.sensors.includes(s.id) && !s.revoked,
      ),
    }))
    .filter(({ zone, assigned }) =>
      [
        zone.site,
        zone.name,
        zone.networks,
        zone.egress,
        zone.proxy,
        ...assigned.map((s) => s.name),
      ]
        .join(" ")
        .toLowerCase()
        .includes(filter.toLowerCase()),
    );
  const active = rows.find((item) => item.i === selected) || rows[0];
  const z = active?.zone;
  const HiveIcon = plan.placement === "cloud" ? Cloud : Server;
  const free = sensors.filter(
    (s) => !s.revoked && !plan.zones.some((z) => z.sensors.includes(s.id)),
  );
  return (
    <div className="cfg-network">
      <section className="box cfg-zones">
        <div className="between">
          <div>
            <h2>Netzwerkzonen</h2>
            <p>
              {amount(
                new Set(plan.zones.map((z) => z.site)).size,
                "Standort",
                "Standorte",
              )}{" "}
              · {amount(plan.zones.length, "Zone", "Zonen")} ·{" "}
              {amount(
                sensors.filter((s) => !s.revoked).length,
                "Sensor",
                "Sensoren",
              )}
            </p>
          </div>
          <Button onClick={() => setEdit(plan.zones.length)}>
            <Plus size={16} />
            Zone hinzufügen
          </Button>
        </div>
        {plan.zones.length > 0 && (
          <div className="cfg-search">
            <Input
              type="search"
              aria-label="Zonen durchsuchen"
              value={filter}
              onChange={(e) => search(e.target.value)}
              placeholder="Standort, Zone, IP oder Sensor suchen"
            />
          </div>
        )}
        <div className="cfg-rows">
          {rows.map(({ zone: t, i, assigned }) => (
            <button
              key={i}
              className="cfg-zone"
              aria-pressed={i === active.i}
              onClick={() => {
                select(i);
                if (window.matchMedia("(max-width: 800px)").matches)
                  requestAnimationFrame(() =>
                    document
                      .querySelector(".cfg-route")
                      ?.scrollIntoView({ block: "nearest" }),
                  );
              }}
            >
              <span className="cfg-siteicon">
                <Network size={19} />
              </span>
              <span>
                <b>{t.name}</b>
                <small>
                  {t.site} · {t.networks.split(",")[0]}
                  {t.networks.includes(",")
                    ? " +" + (t.networks.split(",").length - 1)
                    : ""}
                </small>
              </span>
              <span className="cfg-path">
                {t.proxy ? <Route size={14} /> : <ArrowRight size={14} />}
                {t.proxy ? "Proxy" : "Direkt"}
              </span>
              <span
                className="cfg-count"
                title={assigned.length + " zugewiesen"}
              >
                <i
                  className={
                    "dot " +
                    (!assigned.length
                      ? "idle"
                      : assigned.some((s) => !s.online)
                        ? "red"
                        : "")
                  }
                />
                {assigned.filter((s) => s.online).length}/{assigned.length}{" "}
                online
              </span>
              <ChevronRight size={16} />
            </button>
          ))}
          {!rows.length && (
            <p className="cfg-empty">
              {plan.zones.length
                ? "Keine Zone passt zur Suche."
                : "Lege zuerst eine Zone an und ordne ihr die Sensoren eines Standorts zu."}
            </p>
          )}
        </div>
        <div className="cfg-foot">
          <a href="#sensors">
            <Radio size={15} />
            Sensoren verwalten <ArrowRight size={13} />
          </a>
          <span>
            {free.length ? free.length + " ohne Zone" : "Alle zugeordnet"}
          </span>
        </div>
      </section>
      {z ? (
        <section className="box cfg-route">
          <div className="between">
            <h2>Verbindungsweg</h2>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setEdit(active.i)}
            >
              <Pencil size={14} />
              Bearbeiten
            </Button>
          </div>
          <div className="cfg-map">
            <div className="cfg-stop">
              <span>
                <Radio size={19} />
              </span>
              <div>
                <b>
                  {z.site} · {z.name}
                </b>
                <small>
                  {active.assigned.map((s) => s.name).join(", ") ||
                    "Kein Sensor zugewiesen"}
                </small>
              </div>
            </div>
            <div className="cfg-wire">
              <ArrowDown size={14} />
              {z.proxy
                ? "CONNECT"
                : "HTTPS · Port " + (plan.receiver_port ?? 443)}
            </div>
            {z.proxy && (
              <>
                <div className="cfg-stop">
                  <span>
                    <Workflow size={19} />
                  </span>
                  <div>
                    <b>
                      {z.proxy.startsWith("https:") ? "HTTPS" : "HTTP"}-Proxy
                    </b>
                    <small>{z.proxy.split("//")[1]}</small>
                  </div>
                </div>
                <div className="cfg-wire">
                  <ArrowDown size={14} />
                  HTTPS · Port {plan.receiver_port ?? 443}
                </div>
              </>
            )}
            <div className="cfg-stop destination">
              <span>
                <HiveIcon size={20} />
              </span>
              <div>
                <b>Hive · {plan.placement === "cloud" ? "Cloud" : "Intern"}</b>
                <small>
                  {plan.receiver ? receiverURL(plan) : "Empfänger fehlt"}
                </small>
              </div>
            </div>
          </div>
          <div className="cfg-stats">
            <div>
              <LockKeyhole size={15} />
              {plan.mtls ? "mTLS + Token" : "TLS + Token"}
            </div>
            <div>
              <Database size={15} />
              SQLite am Hive
            </div>
          </div>
          <p className="cfg-note">
            Installationsplan für diese Zone. Änderungen vor Ort anwenden. Der
            Hive sendet keine Befehle.
          </p>
          {plan.receiver ? (
            <Button onClick={() => show(true)} variant="secondary">
              <Terminal size={16} />
              Installationsbefehl
            </Button>
          ) : (
            <Button onClick={() => go("hive")}>Empfänger einrichten</Button>
          )}
          {install && <Install z={z} plan={plan} close={() => show(false)} />}
        </section>
      ) : (
        <Section title="Zentraler Hive" icon={HiveIcon}>
          <p>
            Nur Sensoren laufen in den einzelnen Zonen. Der Empfänger und die
            Datenbank bleiben gemeinsam auf dem Hive.
          </p>
          <Button variant="secondary" onClick={() => go("hive")}>
            Hive & TLS <ArrowRight size={15} />
          </Button>
        </Section>
      )}
      {edit !== undefined && (
        <ZoneEditor
          plan={plan}
          index={edit}
          sensors={sensors}
          save={async (p) => {
            await save(p);
            select(Math.min(edit, p.zones.length - 1));
            search("");
          }}
          close={() => setEdit(undefined)}
        />
      )}
    </div>
  );
}
const channels: Record<Channel, [string, LucideIcon, string]> = {
  teams: [
    "Microsoft Teams",
    MessageSquare,
    "Adaptive Cards per Teams-Workflow",
  ],
  email: ["E-Mail", Mail, "SMTP mit TLS oder STARTTLS"],
  push: ["Web Push", Smartphone, "PWA mit VAPID und persönlichen Geräten"],
  ai: [
    "KI-Analyse",
    ScanEye,
    "Auf Anfrage, ausschließlich aggregierte Zählwerte",
  ],
};

function ComposeBuilder({ close }: { close: () => void }) {
  const [chosen, set] = useState<Channel[]>(["teams"]);
  const [config, generate] = useState(""),
    [error, fail] = useState("");
  function build(data: FormData) {
    const env: Record<string, string> = {};
    const mounts: string[] = [];
    const value = (key: string) => String(data.get(key) || "").trim();
    function secret(key: string, file: string) {
      env[key] = "/run/secrets/" + file;
      mounts.push("/etc/moneypot/" + file + ":/run/secrets/" + file + ":ro");
    }
    if (chosen.includes("teams")) secret("MP_TEAMS_WEBHOOK_FILE", "teams-url");
    if (chosen.includes("push")) {
      env.MP_VAPID_SUBJECT = "mailto:" + value("contact");
      secret("MP_VAPID_KEY_FILE", "vapid.pem");
    }
    if (chosen.includes("email")) {
      env.MP_SMTP_HOST = value("host");
      env.MP_SMTP_FROM = value("from");
      env.MP_SMTP_TO = value("to");
      env.MP_SMTP_MODE = value("mode");
      env.MP_SMTP_PORT = value("port");
      if (value("user")) {
        env.MP_SMTP_USER = value("user");
        secret("MP_SMTP_PASSWORD_FILE", "smtp-password");
      }
    }
    if (chosen.includes("ai")) {
      if (
        !/^https:\/\/[a-zA-Z0-9.-]+(:[0-9]{1,5})?\/[a-zA-Z0-9._/-]+$/.test(
          value("url"),
        )
      )
        throw new Error(
          "HTTPS-Endpunkt ohne Anmeldedaten oder Parameter angeben.",
        );
      env.MP_AI_URL = value("url");
      env.MP_AI_MODEL = value("model");
      if (data.has("key")) secret("MP_AI_KEY_FILE", "model-key");
    }
    if (Object.values(env).some((v) => !v || v.includes("$")))
      throw new Error("Felder prüfen. Dollarzeichen sind nicht zulässig.");
    const lines = Object.entries(env).map(
      ([k, v]) => "      " + k + ": " + JSON.stringify(v),
    );
    generate(
      [
        "services:",
        "  hive:",
        "    environment:",
        ...lines,
        ...(mounts.length
          ? ["    volumes:", ...mounts.map((v) => "      - " + v)]
          : []),
      ].join("\n"),
    );
  }
  return (
    <Modal title="Dienste einrichten" close={close}>
      <form
        className="cfg-zoneform"
        onChange={() => generate("")}
        onSubmit={(e) => {
          e.preventDefault();
          fail("");
          try {
            build(new FormData(e.currentTarget));
          } catch (e) {
            fail(messages(e));
          }
        }}
      >
        <p>
          Lokale Vorlage für Docker Compose. Bestehende Einstellungen beim
          Zusammenführen beibehalten. Keine geheimen Werte eingeben.
        </p>
        {(Object.keys(channels) as Channel[]).map((k) => (
          <div key={k} className="cfg-setup">
            <Toggle
              title={channels[k][0]}
              on={chosen.includes(k)}
              change={(on) => {
                generate("");
                set(on ? [...chosen, k] : chosen.filter((c) => c !== k));
              }}
            />
            {chosen.includes(k) && k === "teams" && (
              <p>
                Signierte HTTPS-URL des Workflows auf dem Hive in{" "}
                <code>/etc/moneypot/teams-url</code> ablegen.
              </p>
            )}
            {chosen.includes(k) && k === "email" && (
              <>
                <Field
                  label="SMTP-Host"
                  name="host"
                  required
                  pattern="[a-zA-Z0-9.\-]+"
                  placeholder="smtp.example.org"
                />
                <div className="cfg-pair">
                  <label>
                    Verschlüsselung
                    <select
                      className="control"
                      name="mode"
                      onChange={(e) => {
                        const port = e.currentTarget.form?.elements.namedItem(
                          "port",
                        ) as HTMLInputElement;
                        port.value = e.target.value === "tls" ? "465" : "587";
                      }}
                    >
                      <option value="starttls">STARTTLS</option>
                      <option value="tls">TLS</option>
                    </select>
                  </label>
                  <Field
                    label="Port"
                    name="port"
                    type="number"
                    min={1}
                    max={65535}
                    required
                    defaultValue="587"
                  />
                </div>
                <Field label="Absender" name="from" type="email" required />
                <Field
                  label="Empfänger / Verteiler"
                  name="to"
                  type="email"
                  required
                />
                <Field
                  label="SMTP-Benutzer (optional)"
                  name="user"
                  hint="Bei Anmeldung das Passwort in /etc/moneypot/smtp-password ablegen."
                />
              </>
            )}
            {chosen.includes(k) && k === "push" && (
              <Field
                label="Kontaktadresse"
                name="contact"
                type="email"
                required
                hint="VAPID-Schlüssel als /etc/moneypot/vapid.pem bereitstellen."
              />
            )}
            {chosen.includes(k) && k === "ai" && (
              <>
                <Field
                  label="Chat-Completions-URL"
                  name="url"
                  type="url"
                  required
                  placeholder="https://modell.example.org/v1/chat/completions"
                />
                <Field label="Modell" name="model" required />
                <label className="cfg-check">
                  <input type="checkbox" name="key" defaultChecked />
                  API-Schlüssel aus /etc/moneypot/model-key
                </label>
              </>
            )}
          </div>
        ))}
        {error && <p role="alert">{error}</p>}
        {config ? (
          <>
            <Code value={config} file="compose.override.yaml" />
            <p>
              Dateien für UID 10001 lesbar bereitstellen. Auf dem Hive mit{" "}
              <code>docker compose config --quiet</code> prüfen und{" "}
              <code>docker compose up -d --force-recreate --wait hive</code>{" "}
              ausführen. Anschließend die Einstellungen neu laden.
            </p>
          </>
        ) : (
          <Button disabled={!chosen.length}>Vorlage erstellen</Button>
        )}
      </form>
    </Modal>
  );
}

const tabItems = [
  ["network", "Netzwerk", Network],
  ["hive", "Hive & TLS", ShieldCheck],
  ["detection", "Erkennung", ScanEye],
  ["integrations", "Integrationen", Settings2],
] as const;
function tabFromUrl() {
  const tab = new URLSearchParams(location.hash.split("?")[1]).get("tab");
  return tab && tabItems.some(([key]) => key === tab) ? tab : "network";
}
export function Settings({
  data,
  applied,
}: {
  data: Snapshot;
  applied: (enabled: boolean) => void;
}) {
  const [config, setConfig] = useState<Config>(),
    [draft, setDraft] = useState<Plan>();
  const [error, fail] = useState(""),
    [notice, toast] = useState(""),
    [busy, wait] = useState(false);
  const [tab, go] = useState(tabFromUrl),
    [builder, setup] = useState(false),
    [reload, retry] = useState(0);
  const [confirm, ask] = useState(false);
  const [exporting, preview] = useState(false);
  const dirty = config && JSON.stringify(config.plan) !== JSON.stringify(draft);
  useEffect(() => {
    let alive = true;
    api<Config>("settings")
      .then((r) => {
        if (alive) {
          setConfig(r);
          setDraft(r.plan);
          fail("");
        }
      })
      .catch((e) => {
        if (alive) fail(messages(e));
      });
    return () => {
      alive = false;
    };
  }, [reload]);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => toast(""), 4500);
    return () => clearTimeout(t);
  }, [notice]);
  useEffect(() => {
    if (!dirty) return;
    const stop = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", stop);
    return () => window.removeEventListener("beforeunload", stop);
  }, [dirty]);
  useEffect(() => {
    const sync = () => go(tabFromUrl());
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  function navigate(value: string) {
    go(value);
    history.replaceState(null, "", "#settings?tab=" + value);
  }
  if (!draft || !config)
    return error ? (
      <div className="stack">
        <p role="alert">{error}</p>
        <Button onClick={() => retry((v) => v + 1)}>Erneut versuchen</Button>
      </div>
    ) : (
      <p>Einstellungen werden geladen …</p>
    );
  const p = draft;
  const update = (patch: Partial<Plan>) => {
    setDraft({ ...p, ...patch });
    toast("");
    fail("");
  };
  async function persist(plan: Plan) {
    const next = await api<Config>("settings", plan, "PUT");
    setConfig(next);
    setDraft(next.plan);
    fail("");
    toast("Einstellungen gespeichert");
    applied(next.configured.ai && !next.plan.paused.includes("ai"));
  }
  async function save() {
    if (busy) return;
    ask(false);
    if (!validReceiverPort(p.receiver_port ?? 443)) {
      navigate("hive");
      fail(
        "Als HTTPS-Port 443 oder 1024 bis 65535 wählen. 2019 und 8421 sind reserviert.",
      );
      return;
    }
    if (
      !Number.isInteger(p.retention) ||
      p.retention < 1 ||
      p.retention > 3650
    ) {
      navigate("detection");
      fail("Die Aufbewahrung muss zwischen 1 und 3.650 ganzen Tagen liegen.");
      return;
    }
    wait(true);
    try {
      await persist(p);
    } catch (e) {
      fail(messages(e));
    } finally {
      wait(false);
    }
  }
  return (
    <div className="cfg">
      <Tabs value={tab} onValueChange={navigate}>
        <div className="cfg-head">
          <TabsList aria-label="Einstellungsbereiche">
            {tabItems.map(([id, text, Icon]) => (
              <TabsTrigger key={id} value={id}>
                <Icon size={16} />
                {text}
              </TabsTrigger>
            ))}
          </TabsList>
          <small>
            {notice ? (
              <span role="status">
                <Check size={14} />
                {notice}
              </span>
            ) : dirty ? (
              "Ungespeichert"
            ) : data.demo ? (
              "Lokale Demo"
            ) : (
              "Version " + p.revision
            )}
          </small>
        </div>
        {error && (
          <div className="cfg-error">
            <p role="alert">{error}</p>
            <Button variant="secondary" onClick={() => retry((v) => v + 1)}>
              Neu laden
            </Button>
          </div>
        )}
        <TabsContent value="network">
          {dirty ? (
            <p>
              Änderungen in den anderen Bereichen zuerst speichern oder
              verwerfen.
            </p>
          ) : (
            <NetworkPlan
              plan={p}
              sensors={data.sensors}
              save={persist}
              go={navigate}
            />
          )}
        </TabsContent>
        <TabsContent value="hive">
          <div className="cfg-grid">
            <Section icon={Server} title="Hive-Server">
              <p>
                Der Hive nimmt Ereignisse an und speichert sie zentral. Die
                folgenden Werte bestimmen die Installationsdateien.
              </p>
              <div className="cfg-options">
                <button
                  aria-pressed={p.placement === "internal"}
                  onClick={() => update({ placement: "internal" })}
                >
                  <Building2 size={18} />
                  Eigenes Netz
                </button>
                <button
                  aria-pressed={p.placement === "cloud"}
                  onClick={() => update({ placement: "cloud" })}
                >
                  <Cloud size={18} />
                  Cloud
                </button>
              </div>
              <div className="cfg-pair cfg-receiver">
                <Field
                  label="Empfänger für Sensoren"
                  placeholder="ingest.example.org"
                  value={p.receiver}
                  onChange={(e) => update({ receiver: e.target.value.trim() })}
                />
                <Field
                  label="HTTPS-Port"
                  type="number"
                  min={1}
                  max={65535}
                  value={p.receiver_port === 0 ? "" : (p.receiver_port ?? 443)}
                  onChange={(e) =>
                    update({ receiver_port: Number(e.target.value) })
                  }
                />
              </div>
              <p className="cfg-note">
                Nur den Hostnamen eingeben. Sensoren senden standardmäßig über
                Port 443.
                {p.receiver && validReceiverPort(p.receiver_port ?? 443) && (
                  <code className="cfg-endpoint">
                    {receiverURL(p)}/api/v1/events
                  </code>
                )}
              </p>
              <Field
                label="Dashboard"
                placeholder="hive.example.org"
                value={p.dashboard}
                onChange={(e) => update({ dashboard: e.target.value.trim() })}
              />
              <Field
                label="Verwaltungsnetze (CIDR)"
                placeholder="10.42.99.0/24"
                value={p.management}
                onChange={(e) => update({ management: e.target.value })}
                hint="Für den Dashboard-Zugriff über Caddy. Mehrere Bereiche mit Kommas trennen."
              />
            </Section>
            <Section icon={FileKey2} title="Zertifikate & Transport">
              <label className="cfg-field">
                Serverzertifikate
                <select
                  className="control"
                  value={p.certificates}
                  onChange={(e) =>
                    update({
                      certificates: e.target.value as Plan["certificates"],
                    })
                  }
                >
                  <option value="auto">Automatisch über Caddy / ACME</option>
                  <option value="existing">Vorhandene Zertifikate (PEM)</option>
                </select>
              </label>
              <p>
                {p.certificates === "auto"
                  ? "Domainprüfung und Erneuerung müssen am Standort möglich sein. Für rein interne Namen die Firmen-PKI verwenden."
                  : "Für beide Hosts unter /etc/caddy/tls/ je eine Zertifikatskette als HOST.crt und den passenden Schlüssel als HOST.key ablegen."}
              </p>
              <Toggle
                title="Client-Zertifikat verlangen (mTLS)"
                on={p.mtls}
                change={(mtls) => update({ mtls })}
                help="Gilt im Caddy-Export für alle Sensoren. Ein eigener Sensor-Token bleibt erforderlich."
              />
              {p.mtls && (
                <p>
                  Die dedizierte CA für Sensorzertifikate auf dem Hive als{" "}
                  <code>/etc/caddy/tls/sensor-ca.pem</code> hinterlegen.
                  Client-Schlüssel verbleiben auf der Sensor-VM.
                </p>
              )}
              <div className="cfg-tip">
                <LockKeyhole size={15} />
                Die Zertifikatsprüfung ist immer aktiv. TLS-Inspektion für den
                Empfänger ausnehmen.
              </div>
              <Button
                variant="secondary"
                disabled={!!dirty || !config.caddy}
                onClick={() => preview(true)}
              >
                <Download size={15} />
                Caddyfile anzeigen
              </Button>
              {!config.caddy && (
                <p>
                  Für den Export beide Hostnamen, Verwaltungsnetze und die
                  Ausgangsadressen aller Zonen speichern.
                </p>
              )}
            </Section>
          </div>
        </TabsContent>
        <TabsContent value="detection">
          <div className="cfg-grid">
            <Section icon={ScanEye} title="Interne Quellen">
              <Field
                label="Grundnetzbereiche (CIDR)"
                value={p.networks}
                onChange={(e) => update({ networks: e.target.value })}
                hint="Kommagetrennt. Alle Zonennetze gelten zusätzlich als intern."
              />
              <Field
                label="Bekannte Prüfgeräte"
                placeholder="10.42.1.5,10.42.1.6"
                value={p.scanners}
                onChange={(e) => update({ scanners: e.target.value })}
                hint="Einzelne IPs. Nur gewöhnliche Kontakte dieser Geräte werden von der Alarmierung ausgenommen."
              />
              <div className="cfg-tip">
                <BellRing size={16} />
                Der erste interne Kontakt alarmiert. Anmeldungen, Befehle und
                Sensorwarnungen werden auch bei bekannten Prüfgeräten gemeldet.
              </div>
              <p>
                Die Regeln gelten nach dem Speichern für neue Alarme und die
                Auswertung der vorhandenen Ereignisse. Frühere Alarme bleiben
                erhalten.
              </p>
            </Section>
            <Section icon={HardDrive} title="Datenbank & Aufbewahrung">
              <dl>
                <div>
                  <dt>Speicherort</dt>
                  <dd>Hive · SQLite (WAL)</dd>
                </div>
                <div>
                  <dt>Datenbankport</dt>
                  <dd>Keiner</dd>
                </div>
                <div>
                  <dt>Bereinigung</dt>
                  <dd>Stündlich</dd>
                </div>
              </dl>
              <Field
                label="Aufbewahrung in Tagen"
                value={p.retention || ""}
                type="number"
                min={1}
                max={3650}
                onChange={(e) => update({ retention: Number(e.target.value) })}
                hint="1 bis 3.650 Tage für Ereignisse, Alarme, Versandaufträge und Verwaltungsprotokoll."
              />
              <p>
                Volume und Sicherungen auf dem Host verschlüsseln. Die Frist
                gilt unabhängig von der Aufbewahrung lokaler Sensordaten.
              </p>
            </Section>
          </div>
        </TabsContent>
        <TabsContent value="integrations">
          <div className="cfg-grid">
            <Section icon={Workflow} title="Dienste am Hive">
              <p>
                Aktive Verbindungen lassen sich hier pausieren. Während der
                Pause entstehen für den Kanal keine neuen Versandaufträge.
              </p>
              {(Object.keys(channels) as Channel[]).map((k) => {
                const [title, Icon, help] = channels[k];
                return (
                  <div className="cfg-channel" key={k}>
                    <Icon size={18} />
                    <Toggle
                      title={title}
                      on={config.configured[k] && !p.paused.includes(k)}
                      disabled={!config.configured[k]}
                      change={(active) =>
                        update({
                          paused: active
                            ? p.paused.filter((v) => v !== k)
                            : [...p.paused, k],
                        })
                      }
                      help={
                        config.configured[k]
                          ? help
                          : "Nicht eingerichtet · " + help
                      }
                    />
                  </div>
                );
              })}
              <Button variant="secondary" onClick={() => setup(true)}>
                <Settings2 size={15} />
                Dienste einrichten
              </Button>
              <a href="#alerts">
                Alarmverlauf und Testalarm <ArrowRight size={14} />
              </a>
            </Section>
            <Section icon={Radio} title="Passive Datenquellen">
              <p>
                Zusätzlich zu den Honeypots können Sensoren vorhandene
                JSONL-Exporte lesen. Die Auswahl erfolgt je Zone.
              </p>
              {(["windows", "suricata", "domains"] as const).map((k, i) => (
                <div className="cfg-source" key={k}>
                  <b>
                    {["Windows Security / AD", "Suricata EVE", "Zeek DNS"][i]}
                  </b>
                  <span>
                    {amount(
                      p.zones.filter((z) => z[k]).length,
                      "Zone",
                      "Zonen",
                    )}{" "}
                    geplant
                  </span>
                  <p>
                    {
                      [
                        "Fehlanmeldungen und Kontosperren mit Quell-IP",
                        "Warnungen des vorhandenen IDS",
                        "Anfragen für ausdrücklich hinterlegte Ködernamen",
                      ][i]
                    }
                  </p>
                </div>
              ))}
              <Button variant="secondary" onClick={() => navigate("network")}>
                Zonen konfigurieren <ArrowRight size={14} />
              </Button>
              <p>
                Die Sensoren übermitteln keine Rohprotokolle, Benutzernamen oder
                abgefragten DNS-Namen.
              </p>
            </Section>
          </div>
        </TabsContent>
      </Tabs>
      {dirty && (
        <div className="cfg-save">
          <span>Änderungen aus allen Bereichen</span>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => {
              setDraft(config.plan);
              fail("");
            }}
          >
            Verwerfen
          </Button>
          <Button
            disabled={busy}
            onClick={() =>
              (p.retention > 0 && p.retention < config.plan.retention) ||
              p.paused.some((k) => !config.plan.paused.includes(k))
                ? ask(true)
                : save()
            }
          >
            <Save size={15} />
            Speichern
          </Button>
        </div>
      )}
      {confirm && (
        <Modal title="Änderungen bestätigen" close={() => ask(false)}>
          {p.retention < config.plan.retention && (
            <p>
              Bei der nächsten Bereinigung werden Daten älter als {p.retention}{" "}
              Tage gelöscht. Vorher sichern.
            </p>
          )}
          {p.paused.length > 0 && (
            <p>
              Pausierte Dienste senden keine neuen Meldungen oder Analysen.
              Ausstehende Zustellungen können nach dem Aktivieren nachgeholt
              werden.
            </p>
          )}
          <Button onClick={save}>Änderungen übernehmen</Button>
        </Modal>
      )}
      {exporting && config.caddy && (
        <Modal title="Caddyfile" close={() => preview(false)}>
          <div className="cfg-install stack">
            <p>
              Für einen eigenen Caddy vor dem Hive auf demselben Host. Vor
              Einsatz Netzbereiche prüfen, Zertifikate bereitstellen und die
              Datei mit <code>caddy validate --config Caddyfile</code>{" "}
              validieren.
            </p>
            <Code value={config.caddy} file="Caddyfile" />
          </div>
        </Modal>
      )}
      {builder && <ComposeBuilder close={() => setup(false)} />}
    </div>
  );
}
