import * as SecureStore from "expo-secure-store";

const SESSION_TOKEN_KEY = "nexusauth.sessionToken";
const SESSION_STORE_OPTIONS = {
  keychainService: "nexusauth.demo.session",
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
} as const;

export function readSessionToken(): Promise<string | null> {
  return SecureStore.getItemAsync(SESSION_TOKEN_KEY, SESSION_STORE_OPTIONS);
}

export function writeSessionToken(token: string): Promise<void> {
  return SecureStore.setItemAsync(SESSION_TOKEN_KEY, token, SESSION_STORE_OPTIONS);
}

export function deleteSessionToken(): Promise<void> {
  return SecureStore.deleteItemAsync(SESSION_TOKEN_KEY, SESSION_STORE_OPTIONS);
}
