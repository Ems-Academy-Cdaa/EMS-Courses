
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const admin = require("firebase-admin");
const crypto = require("crypto");
const { promisify } = require("util");

admin.initializeApp();

const db = admin.firestore();
const auth = admin.auth();
const scryptAsync = promisify(crypto.scrypt);

const HASH_BYTES = 64;
const SALT_BYTES = 16;
const MAX_LOGIN_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

const callableOptions = {
  region: "me-central1",
  enforceAppCheck: true,
};

function normalizeMilitaryId(value) {
  return String(value || "").trim();
}

function normalizeAccessCode(value) {
  return String(value || "").trim();
}

function isValidMilitaryId(value) {
  return /^[0-9]{3,20}$/.test(value);
}

async function hashAccessCode(code) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const derivedKey = await scryptAsync(code, salt, HASH_BYTES);

  return {
    algorithm: "scrypt",
    salt: salt.toString("hex"),
    hash: Buffer.from(derivedKey).toString("hex"),
    updatedAt: admin.firestore.FieldValue.serverTimestamp(),
  };
}

async function verifyAccessCode(code, credential) {
  try {
    if (
      !credential ||
      credential.algorithm !== "scrypt" ||
      typeof credential.salt !== "string" ||
      typeof credential.hash !== "string"
    ) {
      return false;
    }

    const salt = Buffer.from(credential.salt, "hex");
    const storedHash = Buffer.from(credential.hash, "hex");

    if (
      salt.length !== SALT_BYTES ||
      storedHash.length !== HASH_BYTES
    ) {
      return false;
    }

    const derivedKey = Buffer.from(
      await scryptAsync(code, salt, HASH_BYTES)
    );

    return crypto.timingSafeEqual(derivedKey, storedHash);
  } catch {
    return false;
  }
}

function getEmployeeUid(militaryId) {
  return `ems_${militaryId}`;
}

async function checkLoginLock(militaryId) {
  const ref = db.collection("loginAttempts").doc(
    crypto.createHash("sha256").update(militaryId).digest("hex")
  );

  const snapshot = await ref.get();

  if (!snapshot.exists) return;

  const data = snapshot.data();
  const now = Date.now();
  const lockedUntil = data.lockedUntil?.toMillis?.() || 0;

  if (lockedUntil > now) {
    throw new HttpsError(
      "resource-exhausted",
      "تم تجاوز عدد محاولات الدخول. يرجى المحاولة لاحقاً."
    );
  }
}

async function recordFailedLogin(militaryId) {
  const ref = db.collection("loginAttempts").doc(
    crypto.createHash("sha256").update(militaryId).digest("hex")
  );

  await db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    const now = Date.now();

    let attempts = 0;
    let windowStart = now;

    if (snapshot.exists) {
      const data = snapshot.data();
      const oldWindow = data.windowStart?.toMillis?.() || 0;

      if (now - oldWindow < LOCK_MINUTES * 60 * 1000) {
        attempts = Number(data.attempts || 0);
        windowStart = oldWindow;
      }
    }

    attempts += 1;

    const update = {
      attempts,
      windowStart: admin.firestore.Timestamp.fromMillis(windowStart),
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    };

    if (attempts >= MAX_LOGIN_ATTEMPTS) {
      update.lockedUntil = admin.firestore.Timestamp.fromMillis(
        now + LOCK_MINUTES * 60 * 1000
      );
    }

    transaction.set(ref, update);
  });
}

async function clearLoginAttempts(militaryId) {
  const ref = db.collection("loginAttempts").doc(
    crypto.createHash("sha256").update(militaryId).digest("hex")
  );

  await ref.delete();
}

function requireAdminRole(request, allowedRoles) {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "يجب تسجيل الدخول أولاً.");
  }

  const role = request.auth.token.role;

  if (!allowedRoles.includes(role)) {
    throw new HttpsError(
      "permission-denied",
      "ليست لديك الصلاحية لتنفيذ هذا الإجراء."
    );
  }
}

/*
 * Employee login:
 * Military ID + access code
 * Returns a Firebase custom token.
 */
exports.loginEmployee = onCall(callableOptions, async (request) => {
  const militaryId = normalizeMilitaryId(request.data?.militaryId);
  const accessCode = normalizeAccessCode(request.data?.accessCode);

  if (!isValidMilitaryId(militaryId) || !accessCode) {
    throw new HttpsError(
      "invalid-argument",
      "يرجى إدخال الرقم العسكري ورمز الدخول بصورة صحيحة."
    );
  }

  await checkLoginLock(militaryId);

  const userRef = db.collection("users").doc(militaryId);
  const credentialRef = db.collection("employeeCredentials").doc(militaryId);

  const [userSnapshot, credentialSnapshot] = await Promise.all([
    userRef.get(),
    credentialRef.get(),
  ]);

  if (!userSnapshot.exists) {
    await recordFailedLogin(militaryId);
    throw new HttpsError("unauthenticated", "بيانات الدخول غير صحيحة.");
  }

  const employee = userSnapshot.data();

  if (
    employee.employeeId !== militaryId ||
    employee.status !== "active"
  ) {
    await recordFailedLogin(militaryId);
    throw new HttpsError("unauthenticated", "بيانات الدخول غير صحيحة.");
  }

  let isValid = false;

  if (credentialSnapshot.exists) {
    isValid = await verifyAccessCode(
      accessCode,
      credentialSnapshot.data()
    );
  } else if (
    typeof employee.accessCode === "string" &&
    employee.accessCode.length > 0
  ) {
    // Securely migrate this employee's old plaintext code on first login.
    isValid = employee.accessCode === accessCode;

    if (isValid) {
      const hashedCredential = await hashAccessCode(accessCode);

      await db.runTransaction(async (transaction) => {
        const [latestUser, latestCredential] = await Promise.all([
          transaction.get(userRef),
          transaction.get(credentialRef),
        ]);

        if (!latestUser.exists) {
          throw new HttpsError("unauthenticated", "تعذر التحقق من الحساب.");
        }

        if (latestCredential.exists) {
          return;
        }

        const latestEmployee = latestUser.data();

        if (
          latestEmployee.employeeId !== militaryId ||
          latestEmployee.status !== "active" ||
          latestEmployee.accessCode !== accessCode
        ) {
          throw new HttpsError("unauthenticated", "بيانات الدخول غير صحيحة.");
        }

        transaction.set(credentialRef, hashedCredential);
        transaction.update(userRef, {
          accessCode: admin.firestore.FieldValue.delete(),
        });
      });
    }
  }

  if (!isValid) {
    await recordFailedLogin(militaryId);
    throw new HttpsError("unauthenticated", "بيانات الدخول غير صحيحة.");
  }

  await clearLoginAttempts(militaryId);

  const uid = getEmployeeUid(militaryId);

  try {
    await auth.getUser(uid);
  } catch (error) {
    if (error.code === "auth/user-not-found") {
      await auth.createUser({
        uid,
        displayName: employee.fullName || militaryId,
        disabled: false,
      });
    } else {
      throw error;
    }
  }

  await auth.setCustomUserClaims(uid, {
    role: "employee",
    employeeId: militaryId,
  });

  const customToken = await auth.createCustomToken(uid, {
    role: "employee",
    employeeId: militaryId,
  });

  return {
    success: true,
    token: customToken,
    employeeId: militaryId,
    fullName: employee.fullName || "",
  };
});

/*
 * Issue a new employee access code.
 * The plaintext code is returned only to the authorized administrator.
 */
exports.issueEmployeeAccessCode = onCall(
  callableOptions,
  async (request) => {
    requireAdminRole(request, [
      "admin",
      "super_admin",
      "training_manager",
    ]);

    const militaryId = normalizeMilitaryId(request.data?.militaryId);

    if (!isValidMilitaryId(militaryId)) {
      throw new HttpsError("invalid-argument", "الرقم العسكري غير صحيح.");
    }

    const userRef = db.collection("users").doc(militaryId);
    const userSnapshot = await userRef.get();

    if (!userSnapshot.exists) {
      throw new HttpsError("not-found", "الموظف غير موجود.");
    }

    const employee = userSnapshot.data();

    if (
      employee.employeeId !== militaryId ||
      employee.status !== "active"
    ) {
      throw new HttpsError(
        "failed-precondition",
        "حساب الموظف غير نشط أو بياناته غير متطابقة."
      );
    }

    const accessCode = crypto.randomBytes(6).toString("hex");
    const credential = await hashAccessCode(accessCode);

    await db.collection("employeeCredentials").doc(militaryId).set(
      credential
    );

    // Remove any old plaintext code from the employee document.
    await userRef.update({
      accessCode: admin.firestore.FieldValue.delete(),
    });

    const uid = getEmployeeUid(militaryId);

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
      message: "تم إصدار رمز الدخول الجديد بنجاح.",
    };
  }
);

/*
 * Migrate existing employee accounts in batches.
 * Only a super administrator can run this function.
 *
 * Existing employee documents and their IDs are preserved.
 * Plaintext accessCode fields are removed only after the hash is prepared.
 */
exports.migrateEmployeeAccounts = onCall(
  {
    ...callableOptions,
    timeoutSeconds: 540,
    memory: "1GiB",
  },
  async (request) => {
    requireAdminRole(request, ["super_admin"]);

    const startAfterId = normalizeMilitaryId(
      request.data?.startAfterId
    );

    const requestedBatchSize = Number(request.data?.batchSize || 100);
    const batchSize = Math.min(
      Math.max(requestedBatchSize, 1),
      200
    );

    let query = db.collection("users")
      .orderBy(admin.firestore.FieldPath.documentId())
      .limit(batchSize);

    if (startAfterId) {
      query = query.startAfter(startAfterId);
    }

    const snapshot = await query.get();

    if (snapshot.empty) {
      return {
        success: true,
        migrated: 0,
        nextCursor: null,
        finished: true,
      };
    }

    const batch = db.batch();
    let migrated = 0;

    for (const userDoc of snapshot.docs) {
      const employee = userDoc.data();
      const militaryId = userDoc.id;

      if (
        employee.employeeId !== militaryId ||
        typeof employee.accessCode !== "string" ||
        employee.accessCode.length === 0
      ) {
        continue;
      }

      const credentialRef = db
        .collection("employeeCredentials")
        .doc(militaryId);

      const credentialSnapshot = await credentialRef.get();

      if (!credentialSnapshot.exists) {
        const credential = await hashAccessCode(employee.accessCode);
        batch.set(credentialRef, credential);
      }

      batch.update(userDoc.ref, {
        accessCode: admin.firestore.FieldValue.delete(),
      });

      migrated += 1;
    }

    if (migrated > 0) {
      await batch.commit();
    }

    const lastDocument = snapshot.docs[snapshot.docs.length - 1];
    const finished = snapshot.size < batchSize;

    return {
      success: true,
      migrated,
      nextCursor: finished ? null : lastDocument.id,
      finished,
    };
  }
);
