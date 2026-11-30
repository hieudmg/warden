import type {
  DBConnection,
  DBConnectionRequest,
  DependentsResponse,
  Group,
  GroupRequest,
  GroupDependentsResponse,
  HTTPConnection,
  HTTPConnectionRequest,
  KeyPairRequest,
  KeyPairSummary,
  KeyPairVault,
  Project,
  ProjectRequest,
  Report,
  ReportRequest,
  SSHConnection,
  SSHConnectionRequest,
  WishConfiguration,
  WishCallerKeyRequest,
  WishState,
} from "./types"

/** Stable error envelope returned by the Warden JSON API. */
export class ApiError extends Error {
  readonly code: string
  readonly status: number

  constructor(code: string, message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.code = code
    this.status = status
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE"
  json?: unknown
  /** Pre-serialized JSON body sent verbatim (used for uploaded files). */
  body?: string
  signal?: AbortSignal
}

function networkError(error: unknown): ApiError {
  return new ApiError("network_error", error instanceof Error ? error.message : String(error), 0)
}

/** Maps a non-OK response to an ApiError, preferring the stable JSON envelope. */
async function responseError(response: Response): Promise<ApiError> {
  const contentType = response.headers.get("Content-Type") ?? ""
  const text = await response.text()
  if (contentType.includes("application/json") && text !== "") {
    try {
      const envelope = JSON.parse(text) as { code?: string; message?: string }
      return new ApiError(
        envelope.code ?? `http_${response.status}`,
        envelope.message ?? response.statusText,
        response.status,
      )
    } catch {
      // Fall through to the generic status error below.
    }
  }
  return new ApiError(
    `http_${response.status}`,
    response.statusText || `HTTP ${response.status}`,
    response.status,
  )
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T | undefined> {
  const headers = new Headers()
  let body: string | undefined
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json")
    body = JSON.stringify(options.json)
  } else if (options.body !== undefined) {
    headers.set("Content-Type", "application/json")
    body = options.body
  }

  let response: Response
  try {
    response = await fetch(path, {
      method: options.method ?? "GET",
      headers,
      body,
      signal: options.signal,
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error
    }
    throw networkError(error)
  }

  if (response.status === 204) {
    return undefined
  }

  if (!response.ok) {
    throw await responseError(response)
  }

  const contentType = response.headers.get("Content-Type") ?? ""
  const text = await response.text()
  if (text === "") {
    return undefined
  }
  if (!contentType.includes("application/json")) {
    throw new ApiError(
      `http_${response.status}`,
      `unexpected content type ${contentType}`,
      response.status,
    )
  }
  return JSON.parse(text) as T
}

export const api = {
  getWishSettings: (signal?: AbortSignal): Promise<WishState> =>
    request<WishState>("/api/v1/settings/wish", { signal }) as Promise<WishState>,
  updateWishSettings: (payload: WishConfiguration): Promise<WishState> =>
    request<WishState>("/api/v1/settings/wish", { method: "PUT", json: payload }) as Promise<WishState>,
  enrollWishKey: (payload: WishCallerKeyRequest): Promise<WishState> =>
    request<WishState>("/api/v1/settings/wish/keys", { method: "POST", json: payload }) as Promise<WishState>,
  revokeWishKey: (fingerprint: string): Promise<WishState> =>
    request<WishState>(`/api/v1/settings/wish/keys?fingerprint=${encodeURIComponent(fingerprint)}`, { method: "DELETE" }) as Promise<WishState>,

  // SSH connections
  listSSH: (signal?: AbortSignal): Promise<SSHConnection[]> =>
    request<SSHConnection[]>("/api/v1/ssh-connections", { signal }) as Promise<SSHConnection[]>,
  createSSH: (payload: SSHConnectionRequest): Promise<SSHConnection> =>
    request<SSHConnection>("/api/v1/ssh-connections", { method: "POST", json: payload }) as Promise<SSHConnection>,
  updateSSH: (id: number, payload: SSHConnectionRequest): Promise<SSHConnection> =>
    request<SSHConnection>(`/api/v1/ssh-connections/${id}`, { method: "PUT", json: payload }) as Promise<SSHConnection>,
  archiveSSH: (id: number, archived: boolean): Promise<void> =>
    request<void>(`/api/v1/ssh-connections/${id}/archive`, { method: "PUT", json: { archived } }).then(() => undefined),
  deleteSSH: (id: number): Promise<void> =>
    request<void>(`/api/v1/ssh-connections/${id}`, { method: "DELETE" }).then(() => undefined),
  sshDependents: (id: number): Promise<DependentsResponse> =>
    request<DependentsResponse>(`/api/v1/ssh-connections/${id}/dependents`) as Promise<DependentsResponse>,

  // DB connections
  listDB: (signal?: AbortSignal): Promise<DBConnection[]> =>
    request<DBConnection[]>("/api/v1/db-connections", { signal }) as Promise<DBConnection[]>,
  createDB: (payload: DBConnectionRequest): Promise<DBConnection> =>
    request<DBConnection>("/api/v1/db-connections", { method: "POST", json: payload }) as Promise<DBConnection>,
  updateDB: (id: number, payload: DBConnectionRequest): Promise<DBConnection> =>
    request<DBConnection>(`/api/v1/db-connections/${id}`, { method: "PUT", json: payload }) as Promise<DBConnection>,
  archiveDB: (id: number, archived: boolean): Promise<void> =>
    request<void>(`/api/v1/db-connections/${id}/archive`, { method: "PUT", json: { archived } }).then(() => undefined),
  deleteDB: (id: number): Promise<void> =>
    request<void>(`/api/v1/db-connections/${id}`, { method: "DELETE" }).then(() => undefined),
  dbDependents: (id: number): Promise<DependentsResponse> =>
    request<DependentsResponse>(`/api/v1/db-connections/${id}/dependents`) as Promise<DependentsResponse>,

  // HTTP connections: management responses never contain stored credentials.
  listHTTP: (signal?: AbortSignal): Promise<HTTPConnection[]> =>
    request<HTTPConnection[]>("/api/v1/http-connections", { signal }) as Promise<HTTPConnection[]>,
  createHTTP: (payload: HTTPConnectionRequest): Promise<HTTPConnection> =>
    request<HTTPConnection>("/api/v1/http-connections", { method: "POST", json: payload }) as Promise<HTTPConnection>,
  updateHTTP: (id: number, payload: HTTPConnectionRequest): Promise<HTTPConnection> =>
    request<HTTPConnection>(`/api/v1/http-connections/${id}`, { method: "PUT", json: payload }) as Promise<HTTPConnection>,
  archiveHTTP: (id: number, archived: boolean): Promise<void> =>
    request<void>(`/api/v1/http-connections/${id}/archive`, { method: "PUT", json: { archived } }).then(() => undefined),
  deleteHTTP: (id: number): Promise<void> =>
    request<void>(`/api/v1/http-connections/${id}`, { method: "DELETE" }).then(() => undefined),

  // Connection groups
  listGroups: (signal?: AbortSignal): Promise<Group[]> =>
    request<Group[]>("/api/v1/groups", { signal }) as Promise<Group[]>,
  getGroup: (id: number): Promise<Group> =>
    request<Group>(`/api/v1/groups/${id}`) as Promise<Group>,
  createGroup: (payload: GroupRequest): Promise<Group> =>
    request<Group>("/api/v1/groups", { method: "POST", json: payload }) as Promise<Group>,
  updateGroup: (id: number, payload: GroupRequest): Promise<Group> =>
    request<Group>(`/api/v1/groups/${id}`, { method: "PUT", json: payload }) as Promise<Group>,
  deleteGroup: (id: number): Promise<void> =>
    request<void>(`/api/v1/groups/${id}`, { method: "DELETE" }).then(() => undefined),
  groupDependents: (id: number): Promise<GroupDependentsResponse> =>
    request<GroupDependentsResponse>(`/api/v1/groups/${id}/dependents`) as Promise<GroupDependentsResponse>,

  // Key pairs
  listKeyPairs: (signal?: AbortSignal): Promise<KeyPairSummary[]> =>
    request<KeyPairSummary[]>("/api/v1/key-pairs", { signal }) as Promise<KeyPairSummary[]>,
  getKeyPair: (id: number): Promise<KeyPairVault> =>
    request<KeyPairVault>(`/api/v1/key-pairs/${id}`) as Promise<KeyPairVault>,
  createKeyPair: (payload: KeyPairRequest): Promise<KeyPairSummary> =>
    request<KeyPairSummary>("/api/v1/key-pairs", { method: "POST", json: payload }) as Promise<KeyPairSummary>,
  updateKeyPair: (id: number, payload: KeyPairRequest): Promise<KeyPairSummary> =>
    request<KeyPairSummary>(`/api/v1/key-pairs/${id}`, { method: "PUT", json: payload }) as Promise<KeyPairSummary>,
  deleteKeyPair: (id: number): Promise<void> =>
    request<void>(`/api/v1/key-pairs/${id}`, { method: "DELETE" }).then(() => undefined),
  keyPairDependents: (id: number): Promise<DependentsResponse> =>
    request<DependentsResponse>(`/api/v1/key-pairs/${id}/dependents`) as Promise<DependentsResponse>,

  // Projects and reports
  listProjects: (signal?: AbortSignal): Promise<Project[]> =>
    request<Project[]>("/api/v1/projects", { signal }) as Promise<Project[]>,
  createProject: (payload: ProjectRequest): Promise<Project> =>
    request<Project>("/api/v1/projects", { method: "POST", json: payload }) as Promise<Project>,
  listReports: (project: string, signal?: AbortSignal): Promise<Report[]> =>
    request<Report[]>(
      `/api/v1/projects/${encodeURIComponent(project)}/reports`,
      { signal },
    ) as Promise<Report[]>,
  createReport: (payload: ReportRequest): Promise<Report> =>
    request<Report>("/api/v1/reports", { method: "POST", json: payload }) as Promise<Report>,

  // Data transfer (migration between servers). The export is plaintext and
  // contains secrets, so callers must warn before requesting or submitting it.
  exportData: async (): Promise<Blob> => {
    let response: Response
    try {
      response = await fetch("/api/v1/data/export")
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error
      }
      throw networkError(error)
    }
    if (!response.ok) {
      throw await responseError(response)
    }
    return response.blob()
  },
  importData: async (file: File): Promise<void> => {
    const body = await file.text()
    await request<void>("/api/v1/data/import", { method: "POST", body })
  },
}
