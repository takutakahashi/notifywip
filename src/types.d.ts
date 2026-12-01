interface PublicKeyCredential {
  getClientExtensionResults(): AuthenticationExtensionsClientOutputs & { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer; second?: ArrayBuffer } } };
}

interface AuthenticationExtensionsClientInputs {
  prf?: { eval?: { first: string | BufferSource; second?: string | BufferSource } };
}
