import { useEffect, useState } from "react"
import { api } from "@/api/client"
import type { WishCallerKey, WishState } from "@/api/types"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"

export function WishSettings() {
  const [settings, setSettings] = useState<WishState>()
  const [loadAttempt, setLoadAttempt] = useState(0)
  const [enabled, setEnabled] = useState<boolean>()
  const [port, setPort] = useState<string>()
  const [name, setName] = useState("")
  const [publicKey, setPublicKey] = useState("")
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const [revoke, setRevoke] = useState<WishCallerKey>()

  useEffect(() => {
    const controller = new AbortController()
    void api.getWishSettings(controller.signal).then((data) => {
      if (!controller.signal.aborted) setSettings(data)
    }, (err: unknown) => {
      if (!controller.signal.aborted) setError(message(err))
    })
    return () => controller.abort()
  }, [loadAttempt])

  async function change(operation: () => Promise<WishState>, onSuccess: () => void) {
    setPending(true)
    setError("")
    try {
      setSettings(await operation())
      onSuccess()
    } catch (err) {
      setError(message(err))
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="mx-auto grid w-full max-w-4xl gap-4 p-4" aria-labelledby="wish-heading">
      <div>
        <h2 id="wish-heading" className="text-lg font-semibold">Wish</h2>
        <p className="text-sm text-muted-foreground">
          Experimental SSH endpoint for hosted SSH, database, and HTTP commands.
          Every enrolled key can use all active profiles, including database and HTTP writes allowed by their saved credentials.
        </p>
      </div>
      {error && !revoke && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {!settings ? (
        error ? (
          <Button className="justify-self-start" variant="outline" onClick={() => {
            setError("")
            setLoadAttempt((attempt) => attempt + 1)
          }}>Retry</Button>
        ) : <p>Loading…</p>
      ) : (
        <>
          <form className="grid gap-3 rounded-md border p-4" onSubmit={(event) => {
            event.preventDefault()
            void change(() => api.updateWishSettings({
              enabled: enabled ?? settings.enabled, port: Number(port ?? settings.port),
            }), () => { setEnabled(undefined); setPort(undefined) })
          }}>
            <h3 className="font-semibold">Listener</h3>
            <p role="status" className="text-sm">
              {settings.listening ? `Listening on ${settings.address}` : settings.enabled ? "Enabled, not listening" : "Disabled"}
            </p>
            {settings.listener_error && <p role="alert" className="text-sm text-destructive">{settings.listener_error}</p>}
            <label className="flex items-center gap-2 text-sm font-medium">
              <input type="checkbox" checked={enabled ?? settings.enabled} onChange={(event) => setEnabled(event.target.checked)} disabled={pending} />
              Enable Wish
            </label>
            <div className="grid w-32 gap-1.5">
              <Label htmlFor="wish-port">Port</Label>
              <Input id="wish-port" type="number" min={1} max={65535} step={1} required
                value={port ?? settings.port} onChange={(event) => setPort(event.target.value)} disabled={pending} />
            </div>
            <p className="text-sm text-muted-foreground">
              Wish uses the HTTP bind host on a separate port, including when HTTP binds a public or wildcard address.
              You are responsible for firewalling both listeners. Allow direct HTTP access only from your authenticating reverse proxy.
            </p>
            <p className="text-sm text-muted-foreground">Enabling requires an enrolled key. Disabling or changing the active port disconnects callers.</p>
            {settings.host_public_key && (
              <div className="grid gap-1.5">
                <Label htmlFor="wish-host-public-key">Wish host public key</Label>
                <Input id="wish-host-public-key" readOnly value={settings.host_public_key} className="font-mono" />
                <p className="break-all text-sm text-muted-foreground">{settings.host_key_fingerprint}</p>
              </div>
            )}
            <Button type="submit" disabled={pending} className="justify-self-start">Apply</Button>
          </form>
          <div className="grid gap-4 rounded-md border p-4">
            <h3 className="font-semibold">Caller public keys</h3>
            {settings.keys.length === 0 ? <p className="text-sm text-muted-foreground">No keys enrolled.</p> : (
              <ul className="divide-y">
                {settings.keys.map((key) => (
                  <li key={key.fingerprint} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div className="min-w-0 break-all text-sm">
                      <p className="font-medium">{key.name}</p>
                      <code className="text-muted-foreground">{key.fingerprint}</code>
                    </div>
                    <Button type="button" variant="outline" size="sm" disabled={pending} onClick={() => {
                      setError("")
                      setRevoke(key)
                    }}>Revoke {key.name}</Button>
                  </li>
                ))}
              </ul>
            )}
            <form className="grid gap-3" onSubmit={(event) => {
              event.preventDefault()
              void change(() => api.enrollWishKey({ name, public_key: publicKey }), () => { setName(""); setPublicKey("") })
            }}>
              <div className="grid gap-1.5">
                <Label htmlFor="wish-key-name">Key name</Label>
                <Input id="wish-key-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={120} required disabled={pending} />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="wish-caller-key">SSH public key</Label>
                <Textarea id="wish-caller-key" value={publicKey} onChange={(event) => setPublicKey(event.target.value)} required disabled={pending}
                  placeholder="ssh-ed25519 AAAA… laptop" className="font-mono" />
                <p className="text-sm text-muted-foreground">Paste one plain public key line from a dedicated Wish key pair. Do not paste a private key.</p>
              </div>
              <Button type="submit" disabled={pending} className="justify-self-start">Enroll key</Button>
            </form>
          </div>
        </>
      )}
      <Dialog open={revoke !== undefined} onOpenChange={(open) => { if (!open && !pending) { setRevoke(undefined); setError("") } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke {revoke?.name}?</DialogTitle>
            <DialogDescription>Existing Wish connections using this key will disconnect. Disable Wish before revoking its last key.</DialogDescription>
          </DialogHeader>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <DialogFooter>
            <Button variant="outline" disabled={pending} onClick={() => { setRevoke(undefined); setError("") }}>Cancel</Button>
            <Button variant="destructive" disabled={pending} onClick={() => {
              if (revoke) void change(() => api.revokeWishKey(revoke.fingerprint), () => setRevoke(undefined))
            }}>Revoke key</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  )
}

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err)
}
