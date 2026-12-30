export const HEADER_SIZE = 4377;
export const READ_CHUNK_SIZE = 512000;

export const CONFIG_FILES = new Set([
  'package.json',
  'multisite.json'
]);

export const SIGN_TEXT = '"How long do you want these messages to remain secret? I want them to remain secret for as long as men are capable of evil." - Neal Stephenson';

export const EOF_V1 = Buffer.alloc(HEADER_SIZE);
