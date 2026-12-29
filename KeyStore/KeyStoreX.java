// test807c : USAG-KOX KeyStore
package com.example.main; // !! placeholder !!

import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

public final class KeyStoreX {
    public static final int SECURE_LOW = 0x01;
    public static final int SECURE_MID = 0x02;
    public static final int SECURE_HIGH = 0x03;

    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_SIZE = 32;
    private static final int IV_SIZE = 12;
    private static final int TAG_SIZE = 16;

    private static final ExecutorService ThreadSvc = Executors.newCachedThreadPool();
    private static final Handler HandleMain = new Handler(Looper.getMainLooper());

    // callback of Set/Get
    public interface Callback {
        void onSuccess(int level, byte[] result);
        void onError(int level, Exception error);
        void onClear(byte[] data); // just wipes binary
    }

    private KeyStoreX() {}

    // ===== KeyStore API =====
    public static void Set(FragmentActivity activity, int[] lvl, String user, byte[] plain, Callback callback) {
        // check parameter validity
        if (callback == null) return;
        if (activity == null || user == null || user.isEmpty() || plain == null || lvl == null || lvl.length == 0) {
            HandleMain.post(() -> callback.onError(-1, new IllegalArgumentException("invalid arguments")));
            return;
        }
        for (int level : lvl) {
            if (!checkLevel(level)) {
                HandleMain.post(() -> callback.onError(-1, new IllegalArgumentException("invalid security level")));
                return;
            }
        }

        byte[] data = plain.clone();
        ThreadSvc.execute(() -> {
            int currentLvl = -1;
            try {
                // try for each level
                KeyStore ks;
                Exception lastError = null;
                for (int level : lvl) {
                    currentLvl = level;
                    int lvlFlag = level & 0x000f;
                    if (lvlFlag != SECURE_LOW && BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
                        lastError = new GeneralSecurityException("BIOMETRIC_STRONG unavailable");
                        continue;
                    }

                    try {
                        // remove old key
                        ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
                        ks.load(null);
                        if (ks.containsAlias(user)) ks.deleteEntry(user);

                        // set keystore configs
                        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
                                user, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                                .setKeySize(KEY_SIZE * 8)
                                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);
                        if (lvlFlag != SECURE_LOW) { // set BIOMETRIC_STRONG
                            spec.setUserAuthenticationRequired(true).setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG).setInvalidatedByBiometricEnrollment(true);
                        }
                        if (lvlFlag == SECURE_HIGH) spec.setIsStrongBoxBacked(true); // set STRONG_BOX

                        // get key and check config
                        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
                        generator.init(spec.build());
                        SecretKey key = generator.generateKey();
                        level = getLevel(key); // update with actual level
                        if ((level & 0x000f) < lvlFlag) throw new GeneralSecurityException("key level mismatch");
                        currentLvl = (currentLvl & ~0x000f) | (level & 0x000f); // update flag

                        // make cipher (with biometric)
                        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                        cipher.init(Cipher.ENCRYPT_MODE, key);
                        byte[] iv = cipher.getIV();
                        if (iv == null || iv.length != IV_SIZE) {
                            throw new GeneralSecurityException("invalid GCM IV");
                        }
                        authCrypt(activity, user, cipher, data, iv, currentLvl, true, callback);
                        return;
                    } catch (Exception e) {
                        ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
                        ks.load(null);
                        if (ks.containsAlias(user)) ks.deleteEntry(user);
                        lastError = e;
                    }
                }
                throw new GeneralSecurityException("no requested security level is available", lastError);
            } catch (Exception e) {
                int tempLvl = currentLvl;
                HandleMain.post(() -> {
                    callback.onClear(data);
                    callback.onError(tempLvl, e);
                });
            }
        });
    }

    public static void Get(FragmentActivity activity, String user, byte[] encrypted, Callback callback) {
        // check parameter validity
        if (callback == null) return;
        if (activity == null || user == null || user.isEmpty() || encrypted == null || encrypted.length < IV_SIZE + TAG_SIZE) {
            HandleMain.post(() -> callback.onError(-1, new IllegalArgumentException("invalid arguments")));
            return;
        }

        byte[] data = encrypted.clone();
        ThreadSvc.execute(() -> {
            int currentLvl = -1;
            try {
                // load keystore, check level
                KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
                ks.load(null);
                if (!ks.containsAlias(user)) throw new GeneralSecurityException("key not found");
                SecretKey key = (SecretKey) ks.getKey(user, null);
                currentLvl = getLevel(key);

                // split [IV 12B][ENC][TAG 16B]
                byte[] iv = Arrays.copyOfRange(data, 0, IV_SIZE);
                byte[] body = Arrays.copyOfRange(data, IV_SIZE, data.length);
                Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_SIZE * 8, iv));
                authCrypt(activity, user, cipher, body, null, currentLvl, false, callback);
            } catch (Exception e) {
                int tempLvl = currentLvl;
                HandleMain.post(() -> {
                    callback.onClear(data);
                    callback.onError(tempLvl, e);
                });
            }
        });
    }

    public static void Delete(String user) throws Exception {
        if (user == null || user.isEmpty()) throw new IllegalArgumentException("invalid arguments");
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        if (ks.containsAlias(user)) ks.deleteEntry(user);
    }

    // ===== helpers =====
    private static boolean checkLevel(int lvl) {
        lvl = lvl & 0x000f;
        if (lvl == SECURE_LOW || lvl == SECURE_MID || lvl == SECURE_HIGH) {
            return true;
        }
        return false;
    }

    private static int getLevel(SecretKey key) throws Exception {
        KeyInfo info = (KeyInfo) SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER).getKeySpec(key, KeyInfo.class);
        if (info.getKeySize() != KEY_SIZE * 8
                || info.getPurposes() != (KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                || !Arrays.asList(info.getBlockModes()).contains(KeyProperties.BLOCK_MODE_GCM)
                || !Arrays.asList(info.getEncryptionPaddings()).contains(KeyProperties.ENCRYPTION_PADDING_NONE)) {
            throw new GeneralSecurityException("invalid AES-GCM key");
        }
        if (!info.isUserAuthenticationRequired()) return SECURE_LOW; // LOW: no user authentication required
        if (info.getUserAuthenticationType() != KeyProperties.AUTH_BIOMETRIC_STRONG
                || info.getUserAuthenticationValidityDurationSeconds() > 0
                || !info.isInvalidatedByBiometricEnrollment()) {
            throw new GeneralSecurityException("key is not bound to BIOMETRIC_STRONG");
        }
        if (info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX) return SECURE_HIGH; // HIGH: BIOMETRIC_STRONG + STRONGBOX
        if (info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return SECURE_MID; // MID: only BIOMETRIC_STRONG
        throw new GeneralSecurityException("invalid key level or environment");
    }

    private static void authCrypt(FragmentActivity activity, String user, Cipher cipher, byte[] input, byte[] iv, int level, boolean encrypt, Callback callback) {
        if ((level & 0x000f) == SECURE_LOW) { // no biometric
            cipherCrypt(user, cipher, input, iv, level, encrypt, callback);
            return;
        }

        HandleMain.post(() -> { // MID/HIGH requires biometric
            try {
                BiometricPrompt prompt = new BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult auth) {
                                Cipher authorized = auth.getCryptoObject() == null ? null : auth.getCryptoObject().getCipher();
                                if (authorized == null) {
                                    HandleMain.post( () -> {
                                        callback.onClear(input);
                                        callback.onError(level, new GeneralSecurityException("authenticated Cipher unavailable"));
                                    });
                                    return;
                                }
                                ThreadSvc.execute(() -> cipherCrypt(user, authorized, input, iv, level, encrypt, callback));
                            }

                            @Override
                            public void onAuthenticationError(int code, CharSequence message) {
                                HandleMain.post( () -> {
                                    callback.onClear(input);
                                    callback.onError(level, new GeneralSecurityException("biometric auth failed: " + message));
                                });
                            }
                        });
                BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Biometric auth required")
                        .setNegativeButtonText("Cancel")
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .build();
                prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
            } catch (Exception e) {
                HandleMain.post(() -> {
                    callback.onClear(input);
                    callback.onError(level, e);
                });
            }
        });
    }

    private static void cipherCrypt(String user, Cipher cipher, byte[] input, byte[] iv, int level, boolean encrypt, Callback callback) {
        try {
            cipher.updateAAD(user.getBytes(StandardCharsets.UTF_8));
            byte[] output = cipher.doFinal(input);
            if (encrypt) {
                byte[] result = new byte[IV_SIZE + output.length];
                System.arraycopy(iv, 0, result, 0, IV_SIZE);
                System.arraycopy(output, 0, result, IV_SIZE, output.length);
                output = result;
            }
            byte[] result = output;
            HandleMain.post(() -> {
                callback.onClear(input);
                callback.onSuccess(level, result);
            });
        } catch (Exception e) {
            HandleMain.post(() -> {
                callback.onClear(input);
                callback.onError(level, e);
            });
        }
    }
}