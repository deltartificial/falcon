/* The machine-dependent definitions of the JDK's jni_md.h for 64-bit Linux and macOS (LP64) and
 * Windows (LLP64), with the jni.h of the build's JDK, when gradle -PfalconPlatforms=... builds the
 * shim for other platforms. */
#ifndef _JAVASOFT_JNI_MD_H_
#define _JAVASOFT_JNI_MD_H_

#ifdef _WIN32
#define JNIEXPORT __declspec(dllexport)
#define JNIIMPORT __declspec(dllimport)
typedef long jint;
typedef __int64 jlong;
#else
#define JNIEXPORT __attribute__((visibility("default")))
#define JNIIMPORT __attribute__((visibility("default")))
typedef int jint;
typedef long jlong;
#endif

typedef signed char jbyte;

/* Empty on every 64-bit platform, as newer jni.h define it themselves. */
#define JNICALL

#endif /* !_JAVASOFT_JNI_MD_H_ */
