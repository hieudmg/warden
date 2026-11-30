import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, expect, test, vi } from "vitest"
import { api } from "@/api/client"
import { WishSettings } from "./wish-settings"

afterEach(() => vi.restoreAllMocks())

test("enrolls a dedicated key, applies a port, and reports a bind failure without displaying it as active", async () => {
  const user = userEvent.setup()
  const initial = { enabled: false, listening: false, port: 2222, address: "127.0.0.1:2222", keys: [],
    host_public_key: "", host_key_fingerprint: "", listener_error: "" }
  const enrolled = { ...initial, keys: [{ name: "Laptop", fingerprint: "SHA256:fixture" }] }
  const active = { ...enrolled, enabled: true, listening: true, port: 2233, address: "127.0.0.1:2233" }
  vi.spyOn(api, "getWishSettings").mockResolvedValue(initial)
  const put = vi.spyOn(api, "updateWishSettings").mockResolvedValueOnce(active).mockRejectedValueOnce(new Error("Wish port unavailable"))
  const add = vi.spyOn(api, "enrollWishKey").mockResolvedValue(enrolled)
  render(<WishSettings />)
  await screen.findByText("Disabled")
  await user.type(screen.getByLabelText("Key name"), "Laptop")
  await user.type(screen.getByLabelText("SSH public key"), "ssh-ed25519 fixture")
  await user.click(screen.getByRole("button", { name: "Enroll key" }))
  expect(add).toHaveBeenCalledWith({ name: "Laptop", public_key: "ssh-ed25519 fixture" })
  expect(await screen.findByText("SHA256:fixture")).toBeVisible()
  await user.click(screen.getByRole("checkbox", { name: "Enable Wish" }))
  const port = screen.getByLabelText("Port")
  await user.clear(port)
  await user.type(port, "2233")
  await user.click(screen.getByRole("button", { name: "Apply" }))
  expect(put).toHaveBeenCalledWith({ enabled: true, port: 2233 })
  expect(await screen.findByText("Listening on 127.0.0.1:2233")).toBeVisible()
  await user.clear(port)
  await user.type(port, "2244")
  await user.click(screen.getByRole("button", { name: "Apply" }))
  expect(await screen.findByRole("alert")).toHaveTextContent("Wish port unavailable")
  expect(screen.getByText("Listening on 127.0.0.1:2233")).toBeVisible()
})
