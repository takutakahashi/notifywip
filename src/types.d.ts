interface PublicKeyCredential {
  getClientExtensionResults(): AuthenticationExtensionsClientOutputs & { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer; second?: ArrayBuffer } } };
}

interface PublicKeyCredentialConstructor {
  getClientCapabilities?: () => Promise<{ prf?: boolean; [key: string]: boolean | undefined }>;
}

interface AuthenticationExtensionsClientInputs {
  prf?: { eval?: { first: string | BufferSource; second?: string | BufferSource } };
}
