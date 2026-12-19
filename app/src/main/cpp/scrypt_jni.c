/* JNI entry for com.agepony.app.security.NativeScrypt (AgePony 5.4.0). */
#include <jni.h>

#include "scrypt_romix.h"

JNIEXPORT jint JNICALL
Java_com_agepony_app_security_NativeScrypt_romix(JNIEnv *env, jclass clazz, jbyteArray block, jint log_n, jint r, jint p) {
    jbyte *bytes;
    jsize  len;
    int    rc;

    (void) clazz;
    if (block == NULL || log_n < 1 || r < 1 || p < 1) {
        return AGEPONY_SCRYPT_BAD_ARGS;
    }
    len   = (*env)->GetArrayLength(env, block);
    bytes = (*env)->GetByteArrayElements(env, block, NULL);
    if (bytes == NULL) {
        return AGEPONY_SCRYPT_NO_MEMORY;
    }
    rc = agepony_scrypt_romix((uint8_t *) bytes, (size_t) len, (unsigned) log_n, (size_t) r, (size_t) p);
    /* Mode 0 copies the result back when the VM handed out a copy, and frees that copy. */
    (*env)->ReleaseByteArrayElements(env, block, bytes, 0);
    return rc;
}
