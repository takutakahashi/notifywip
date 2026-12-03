export type WorkStatus = 'in_progress' | 'done' | 'need_action';

export interface TaskUpdate {
  status: WorkStatus;
  comment: string;
  timestamp: string;
}

export interface StatusLink {
  label: string;
  url: string;
}

export interface StatusPayload {
  title: string;
  status: WorkStatus;
  tasks: TaskUpdate[];
  links?: StatusLink[];
}

export interface EncryptedEnvelope {
  version: 1;
  algorithm: 'RSA-OAEP-256+A256GCM';
  wrappedKey: string;
  iv: string;
  ciphertext: string;
}
