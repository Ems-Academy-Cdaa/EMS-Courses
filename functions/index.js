
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const {
  getFirestore,
  FieldValue,
  Timestamp
} = require("firebase-admin/firestore");
const crypto = require("crypto");

initializeApp();

const db = getFirestore();
const auth = getAuth();

const REGION = "us-central1";
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000;

function normalizeMilitaryId(value) {
  return String(value || "").trim();
}

function makeHash(code, salt) {
  return crypto.scryptSync(code, salt, 64).toString("hex");
}

function safeCompare(a, b) {
  const first = Buffer.from(a, "hex");
  const second = Buffer.from(b, "hex");

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

function rateLimitId(id) {
  return crypto.createHash("sha256").update(id).digest("hex");
}

function employeeUid(id) {
  return `ems_${id}`;
}

function validateMilitaryId(id) {
  return /^[0-9]{3,20}$/.test(id);
}

function isAdmin(request) {
  const role = request.auth?.token?.role;

  return Boolean(
    request.auth &&
    ["admin", "super_admin", "training_manager"].includes(role)
  );
}

async function checkRateLimit(militaryId) {
  const ref = db.collection("loginAttempts")
    .doc(rateLimitId(militaryId));

  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const now = Date.now();

    let attempts = 0;
    let windowStart = now;

    if (snap.exists) {
      const data = snap.data();
      const previousStart = data.windowStart?.toMillis?.() || 0;

      if (now - previousStart < WINDOW_MS) {
        attempts = Number(data.attempts || 0);
        windowStart = previousStart;
      }
    }

    if (attempts >= MAX_ATTEMPTS) {
      return false;
    }

    tx.set(ref, {
      attempts: attempts + 1,
      windowStart: Timestamp.fromMillis(windowStart),
      updatedAt: FieldValue.serverTimestamp()
    });

    return true;
  });
}

async function clearRateLimit(militaryId) {
  await db.collection("loginAttempts")
    .doc(rateLimitId(militaryId))
    .delete();
}

/*
 * Employee login
 * Username = Military ID
 * Password = Administration-issued access code
 */

exports.loginEmployee = onCall(
  {
    region: REGION,
    enforceAppCheck: true,
    maxInstances: 10
  },
  async (request) => {
    const militaryId = normalizeMilitaryId(
      request.data?.militaryId
    );

    const accessCode = String(
      request.data?.accessCode || ""
    ).trim();

    if (
      !validateMilitaryId(militaryId) ||
      accessCode.length < 1 ||
      accessCode.length > 100
    ) {
      throw new HttpsError(
        "invalid-argument",
        "يرجى إدخال الرقم العسكري وكود الدخول بصورة صحيحة."
      );
    }

    const allowed = await checkRateLimit(militaryId);

    if (!allowed) {
      throw new HttpsError(
        "resource-exhausted",
        "تم تجاوز عدد المحاولات. حاول بعد 15 دقيقة."
      );
    }

    const userRef = db.collection("users").doc(militaryId);
    const credentialRef = db.collection("employeeCredentials")
      .doc(militaryId);

    try {
      const [userSnap, credentialSnap] = await Promise.all([
        userRef.get(),
        credentialRef.get()
      ]);

      if (!userSnap.exists) {
        throw new HttpsError(
          "permission-denied",
          "بيانات الدخول غير صحيحة أو الحساب غير متاح."
        );
      }

      const employee = userSnap.data();

      if (
        String(employee.employeeId || "") !== militaryId ||
        employee.status !== "active"
      ) {
        throw new HttpsError(
          "permission-denied",
          "بيانات الدخول غير صحيحة أو الحساب غير متاح."
        );
      }

      let validCode = false;

      if (credentialSnap.exists) {
        const credential = credentialSnap.data();

        const calculatedHash = makeHash(
          accessCode,
          credential.salt
        );

        validCode = safeCompare(
          calculatedHash,
          credential.hash
        );
      } else {
        // انتقال آمن من كود الدخول التجريبي القديم
        const oldCode = String(employee.accessCode || "");

        validCode =
          oldCode.length > 0 &&
          oldCode === accessCode;

        if (validCode) {
          const salt = crypto.randomBytes(16).toString("hex");
          const hash = makeHash(accessCode, salt);

          await db.runTransaction(async (tx) => {
            const latestCredential = await tx.get(credentialRef);
            const latestUser = await tx.get(userRef);

            if (!latestUser.exists) {
              throw new HttpsError(
                "permission-denied",
                "الحساب غير متاح."
              );
            }

            if (!latestCredential.exists) {
              tx.set(credentialRef, {
                salt,
                hash,
                updatedAt: FieldValue.serverTimestamp()
              });

              tx.update(userRef, {
                accessCode: FieldValue.delete()
              });
            }
          });
        }
      }

      if (!validCode) {
        throw new HttpsError(
          "permission-denied",
          "بيانات الدخول غير صحيحة أو الحساب غير متاح."
        );
      }

      const uid = employeeUid(militaryId);
      let authUser;

      try {
        authUser = await auth.getUser(uid);

        if (authUser.disabled) {
          throw new HttpsError(
            "permission-denied",
            "الحساب غير متاح. يرجى مراجعة الإدارة."
          );
        }
      } catch (error) {
        if (error.code !== "auth/user-not-found") {
          throw error;
        }

        authUser = await auth.createUser({
          uid,
          displayName: String(
            employee.fullName || militaryId
          ),
          disabled: false
        });
      }

      await auth.setCustomUserClaims(uid, {
        role: "employee",
        employeeId: militaryId
      });

      await userRef.set({
        authUid: uid,
        migrationStatus: "completed",
        lastLoginAt: FieldValue.serverTimestamp()
      }, { merge: true });

      const customToken = await auth.createCustomToken(uid);

      await clearRateLimit(militaryId);

      return {
        success: true,
        customToken,
        employeeId: militaryId,
        profile: {
          fullName: employee.fullName || "",
          rank: employee.rank || "",
          jobTitle: employee.jobTitle || "",
          governorate: employee.governorate || "",
          phone: employee.phone || "",
          email: employee.email || ""
        }
      };

    } catch (error) {
      if (error instanceof HttpsError) {
        throw error;
      }

      console.error("Employee login error:", error);

      throw new HttpsError(
        "internal",
        "تعذر تسجيل الدخول حالياً. يرجى المحاولة لاحقاً."
      );
    }
  }
);

/*
 * Administration: issue a new employee access code.
 * Only authenticated administrators with approved claims.
 */

exports.issueEmployeeAccessCode = onCall(
  {
    region: REGION,
    enforceAppCheck: true,
    maxInstances: 5
  },
  async (request) => {
    if (!isAdmin(request)) {
      throw new HttpsError(
        "permission-denied",
        "ليس لديك صلاحية إصدار أكواد الدخول."
      );
    }

    const militaryId = normalizeMilitaryId(
      request.data?.militaryId
    );

    if (!validateMilitaryId(militaryId)) {
      throw new HttpsError(
        "invalid-argument",
        "الرقم العسكري غير صحيح."
      );
    }

    const userRef = db.collection("users").doc(militaryId);
    const credentialRef = db.collection("employeeCredentials")
      .doc(militaryId);

    const userSnap = await userRef.get();

    if (!userSnap.exists || userSnap.data().status !== "active") {
      throw new HttpsError(
        "not-found",
        "الموظف غير موجود أو حسابه غير نشط."
      );
    }

    // كود عشوائي يصدر مرة واحدة ويُعرض للإدارة
    const accessCode = crypto.randomBytes(6)
      .toString("hex")
      .toUpperCase();

    const salt = crypto.randomBytes(16).toString("hex");
    const hash = makeHash(accessCode, salt);

    await credentialRef.set({
      salt,
      hash,
      updatedAt: FieldValue.serverTimestamp(),
      issuedBy: request.auth.uid
    });

    // إبطال جلسات الموظف السابقة بعد تغيير الكود
    const uid = employeeUid(militaryId);

    try {
      await auth.revokeRefreshTokens(uid);
    } catch (error) {
      if (error.code !== "auth/user-not-found") {
        throw error;
      }
    }

    return {
      success: true,
      militaryId,
      accessCode,
      message: "تم إصدار كود الدخول. أرسله للموظف بصورة آمنة."
    };
  }
);
