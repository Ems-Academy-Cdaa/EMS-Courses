
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const admin = require("firebase-admin");
const crypto = require("crypto");
const { promisify } = require("util");

if (!admin.apps.length) {
  admin.initializeApp();
}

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

const ROLES = {
  SUPER_ADMIN: "super_admin",
  SUPERVISOR: "supervisor",
  EMPLOYEE: "employee",
};

// الأدوار القديمة مقبولة مؤقتاً فقط أثناء ترحيل الحسابات
const LEGACY_SUPERVISOR_ROLE = "training_manager";

function normalizeMilitaryId(value) {
  return String(value || "").trim();
}

function normalizeAccessCode(value) {
  return String(value || "").trim();
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function isValidMilitaryId(value) {
  return /^[0-9]{3,20}$/.test(value);
}

function getEmployeeUid(militaryId) {
  return `ems_${militaryId}`;
}

function requireAdminRole(request, allowedRoles) {
  if (!request.auth) {
    throw new HttpsError(
      "unauthenticated",
      "يجب تسجيل الدخول أولاً."
    );
  }

  const role = request.auth.token.role;

  if (!allowedRoles.includes(role)) {
    throw new HttpsError(
      "permission-denied",
      "ليست لديك الصلاحية لتنفيذ هذا الإجراء."
    );
  }
}

function requireSuperAdmin(request) {
  requireAdminRole(request, [ROLES.SUPER_ADMIN]);
}

function isSupervisorRole(role) {
  return (
    role === ROLES.SUPERVISOR ||
    role === LEGACY_SUPERVISOR_ROLE
  );
}


// ======================================
// تشفير رموز دخول المسعفين
// ======================================

async function hashAccessCode(code) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const derivedKey = await scryptAsync(
    code,
    salt,
    HASH_BYTES
  );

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

    return crypto.timingSafeEqual(
      derivedKey,
      storedHash
    );
  } catch {
    return false;
  }
}


// ======================================
// حماية محاولات تسجيل الدخول
// ======================================

function getLoginAttemptRef(militaryId) {
  const hashedId = crypto
    .createHash("sha256")
    .update(militaryId)
    .digest("hex");

  return db.collection("loginAttempts").doc(hashedId);
}

async function checkLoginLock(militaryId) {
  const ref = getLoginAttemptRef(militaryId);
  const snapshot = await ref.get();

  if (!snapshot.exists) return;

  const data = snapshot.data();
  const lockedUntil = data.lockedUntil?.toMillis?.() || 0;

  if (lockedUntil > Date.now()) {
    throw new HttpsError(
      "resource-exhausted",
      "تم تجاوز عدد محاولات الدخول. يرجى المحاولة لاحقاً."
    );
  }
}

async function recordFailedLogin(militaryId) {
  const ref = getLoginAttemptRef(militaryId);

  await db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    const now = Date.now();

    let attempts = 0;
    let windowStart = now;

    if (snapshot.exists) {
      const data = snapshot.data();
      const oldWindow = data.windowStart?.toMillis?.() || 0;

      if (
        oldWindow > 0 &&
        now - oldWindow < LOCK_MINUTES * 60 * 1000
      ) {
        attempts = Number(data.attempts || 0);
        windowStart = oldWindow;
      }
    }

    attempts += 1;

    const update = {
      attempts,
      windowStart: admin.firestore.Timestamp.fromMillis(
        windowStart
      ),
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    };

    if (attempts >= MAX_LOGIN_ATTEMPTS) {
      update.lockedUntil =
        admin.firestore.Timestamp.fromMillis(
          now + LOCK_MINUTES * 60 * 1000
        );
    }

    transaction.set(ref, update);
  });
}

async function clearLoginAttempts(militaryId) {
  await getLoginAttemptRef(militaryId).delete();
}


// ======================================
// حذف مستندات مجموعة Firestore
// ======================================

async function deleteCollection(collectionName) {
  let deleted = 0;

  while (true) {
    const snapshot = await db
      .collection(collectionName)
      .limit(400)
      .get();

    if (snapshot.empty) break;

    const batch = db.batch();

    snapshot.docs.forEach((document) => {
      batch.delete(document.ref);
    });

    await batch.commit();
    deleted += snapshot.size;
  }

  return deleted;
}


// ======================================
// تسجيل دخول المسعف
// ======================================

exports.loginEmployee = onCall(
  callableOptions,
  async (request) => {
    const militaryId = normalizeMilitaryId(
      request.data?.militaryId
    );

    const accessCode = normalizeAccessCode(
      request.data?.accessCode
    );

    if (
      !isValidMilitaryId(militaryId) ||
      !accessCode ||
      accessCode.length > 100
    ) {
      throw new HttpsError(
        "invalid-argument",
        "يرجى إدخال الرقم العسكري ورمز الدخول بصورة صحيحة."
      );
    }

    await checkLoginLock(militaryId);

    const userRef = db.collection("users").doc(militaryId);
    const credentialRef = db
      .collection("employeeCredentials")
      .doc(militaryId);

    const [userSnapshot, credentialSnapshot] =
      await Promise.all([
        userRef.get(),
        credentialRef.get(),
      ]);

    if (!userSnapshot.exists) {
      await recordFailedLogin(militaryId);

      throw new HttpsError(
        "unauthenticated",
        "بيانات الدخول غير صحيحة."
      );
    }

    const employee = userSnapshot.data();

    if (
      employee.employeeId !== militaryId ||
      employee.status !== "active"
    ) {
      await recordFailedLogin(militaryId);

      throw new HttpsError(
        "unauthenticated",
        "بيانات الدخول غير صحيحة."
      );
    }

    let isValid = false;

    // الحسابات التي لديها رمز مشفر
    if (credentialSnapshot.exists) {
      isValid = await verifyAccessCode(
        accessCode,
        credentialSnapshot.data()
      );
    }

    // ترحيل الحسابات القديمة التي ما زالت تستخدم رمزاً نصياً
    else if (
      typeof employee.accessCode === "string" &&
      employee.accessCode.length > 0
    ) {
      if (employee.accessCode === accessCode) {
        const hashedCredential =
          await hashAccessCode(accessCode);

        const migrationResult = await db.runTransaction(
          async (transaction) => {
            const [latestUser, latestCredential] =
              await Promise.all([
                transaction.get(userRef),
                transaction.get(credentialRef),
              ]);

            if (!latestUser.exists) {
              return { valid: false };
            }

            // إذا سبق طلب آخر ترحيل الرمز،
            // يجب التحقق من الرمز المشفر الموجود.
            if (latestCredential.exists) {
              return {
                existingCredential:
                  latestCredential.data(),
              };
            }

            const latestEmployee = latestUser.data();

            if (
              latestEmployee.employeeId !== militaryId ||
              latestEmployee.status !== "active" ||
              latestEmployee.accessCode !== accessCode
            ) {
              return { valid: false };
            }

            transaction.set(
              credentialRef,
              hashedCredential
            );

            transaction.update(userRef, {
              accessCode:
                admin.firestore.FieldValue.delete(),
            });

            return { valid: true };
          }
        );

        if (migrationResult.existingCredential) {
          isValid = await verifyAccessCode(
            accessCode,
            migrationResult.existingCredential
          );
        } else {
          isValid = migrationResult.valid === true;
        }
      }
    }

    if (!isValid) {
      await recordFailedLogin(militaryId);

      throw new HttpsError(
        "unauthenticated",
        "بيانات الدخول غير صحيحة."
      );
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
      role: ROLES.EMPLOYEE,
      employeeId: militaryId,
    });

    const customToken = await auth.createCustomToken(uid, {
      role: ROLES.EMPLOYEE,
      employeeId: militaryId,
    });

    return {
      success: true,
      token: customToken,
      employeeId: militaryId,
      fullName: employee.fullName || "",
    };
  }
);


// ======================================
// إصدار رمز دخول المسعف
// ======================================

exports.issueEmployeeAccessCode = onCall(
  callableOptions,
  async (request) => {
    requireAdminRole(request, [
      ROLES.SUPER_ADMIN,
      ROLES.SUPERVISOR,
    ]);

    const militaryId = normalizeMilitaryId(
      request.data?.militaryId
    );

    if (!isValidMilitaryId(militaryId)) {
      throw new HttpsError(
        "invalid-argument",
        "الرقم العسكري غير صحيح."
      );
    }

    const userRef = db.collection("users").doc(militaryId);
    const credentialRef = db
      .collection("employeeCredentials")
      .doc(militaryId);

    const accessCode = crypto.randomBytes(6).toString("hex");
    const credential = await hashAccessCode(accessCode);

    await db.runTransaction(async (transaction) => {
      const userSnapshot = await transaction.get(userRef);

      if (!userSnapshot.exists) {
        throw new HttpsError(
          "not-found",
          "الموظف غير موجود."
        );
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

      transaction.set(credentialRef, credential);

      transaction.update(userRef, {
        accessCode:
          admin.firestore.FieldValue.delete(),
        updatedAt:
          admin.firestore.FieldValue.serverTimestamp(),
      });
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


// ======================================
// ترحيل رموز دخول المسعفين القديمة
// ======================================

exports.migrateEmployeeAccounts = onCall(
  {
    ...callableOptions,
    timeoutSeconds: 540,
    memory: "1GiB",
  },
  async (request) => {
    requireSuperAdmin(request);

    const startAfterId = normalizeMilitaryId(
      request.data?.startAfterId
    );

    const requestedBatchSize = Number(
      request.data?.batchSize || 100
    );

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
        const credential = await hashAccessCode(
          employee.accessCode
        );

        batch.set(credentialRef, credential);
      }

      batch.update(userDoc.ref, {
        accessCode:
          admin.firestore.FieldValue.delete(),
      });

      migrated++;
    }

    if (migrated > 0) {
      await batch.commit();
    }

    const lastDocument =
      snapshot.docs[snapshot.docs.length - 1];

    const finished = snapshot.size < batchSize;

    return {
      success: true,
      migrated,
      nextCursor: finished ? null : lastDocument.id,
      finished,
    };
  }
);


// ======================================
// إنشاء مشرف
// الدور المعتمد: supervisor
// ======================================

exports.createSupervisor = onCall(
  callableOptions,
  async (request) => {
    requireSuperAdmin(request);

    const fullName = String(
      request.data?.fullName || ""
    ).trim();

    const email = normalizeEmail(request.data?.email);
    const password = String(
      request.data?.password || ""
    );

    if (
      !fullName ||
      !email ||
      password.length < 8
    ) {
      throw new HttpsError(
        "invalid-argument",
        "يرجى إدخال الاسم والبريد وكلمة مرور لا تقل عن 8 أحرف."
      );
    }

    let newUser;

    try {
      newUser = await auth.createUser({
        email,
        password,
        displayName: fullName,
        disabled: false,
      });
    } catch (error) {
      if (error.code === "auth/email-already-exists") {
        throw new HttpsError(
          "already-exists",
          "هذا البريد الإلكتروني مسجل مسبقاً."
        );
      }

      throw new HttpsError(
        "internal",
        "تعذر إنشاء حساب المشرف."
      );
    }

    try {
      await auth.setCustomUserClaims(newUser.uid, {
        role: ROLES.SUPERVISOR,
      });

      await db.collection("supervisors")
        .doc(newUser.uid)
        .set({
          uid: newUser.uid,
          fullName,
          email,
          role: ROLES.SUPERVISOR,
          status: "active",
          createdAt:
            admin.firestore.FieldValue.serverTimestamp(),
          createdBy: request.auth.uid,
        });

      return {
        success: true,
        uid: newUser.uid,
        message: "تم إنشاء حساب المشرف بنجاح.",
      };

    } catch (error) {
      await auth.deleteUser(newUser.uid).catch(() => {});

      throw new HttpsError(
        "internal",
        "تعذر حفظ بيانات المشرف."
      );
    }
  }
);


// ======================================
// تعديل مشرف
// لا يسمح بترقية المشرف إلى مشرف عام
// ======================================

exports.updateSupervisor = onCall(
  callableOptions,
  async (request) => {
    requireSuperAdmin(request);

    const uid = String(request.data?.uid || "").trim();
    const fullName = String(
      request.data?.fullName || ""
    ).trim();

    const email = normalizeEmail(request.data?.email);
    const password = String(
      request.data?.password || ""
    );

    const status = String(
      request.data?.status || ""
    );

    if (!uid || !fullName || !email) {
      throw new HttpsError(
        "invalid-argument",
        "بيانات المشرف غير مكتملة."
      );
    }

    if (!["active", "inactive"].includes(status)) {
      throw new HttpsError(
        "invalid-argument",
        "حالة المشرف غير صحيحة."
      );
    }

    if (password && password.length < 8) {
      throw new HttpsError(
        "invalid-argument",
        "كلمة المرور يجب ألا تقل عن 8 أحرف."
      );
    }

    const supervisorRef = db
      .collection("supervisors")
      .doc(uid);

    const supervisorSnapshot = await supervisorRef.get();

    if (!supervisorSnapshot.exists) {
      throw new HttpsError(
        "not-found",
        "المشرف غير موجود."
      );
    }

    const supervisorData = supervisorSnapshot.data();

    if (!isSupervisorRole(supervisorData.role)) {
      throw new HttpsError(
        "permission-denied",
        "الحساب المستهدف ليس حساب مشرف معتمداً."
      );
    }

    const targetUser = await auth.getUser(uid);
    const targetRole = targetUser.customClaims?.role;

    if (
      targetRole === ROLES.SUPER_ADMIN ||
      (
        targetRole &&
        !isSupervisorRole(targetRole)
      )
    ) {
      throw new HttpsError(
        "permission-denied",
        "لا يمكن تعديل هذا الحساب."
      );
    }

    const authUpdate = {
      displayName: fullName,
      email,
      disabled: status !== "active",
    };

    if (password) {
      authUpdate.password = password;
    }

    try {
      await auth.updateUser(uid, authUpdate);

      await auth.setCustomUserClaims(uid, {
        role: ROLES.SUPERVISOR,
      });

      await supervisorRef.update({
        fullName,
        email,
        role: ROLES.SUPERVISOR,
        status,
        updatedAt:
          admin.firestore.FieldValue.serverTimestamp(),
        updatedBy: request.auth.uid,
      });

      return {
        success: true,
        message: "تم تحديث بيانات المشرف بنجاح.",
      };

    } catch (error) {
      if (error instanceof HttpsError) throw error;

      throw new HttpsError(
        "internal",
        "تعذر تحديث حساب المشرف."
      );
    }
  }
);


// ======================================
// حذف مشرف
// ======================================

exports.deleteSupervisor = onCall(
  callableOptions,
  async (request) => {
    requireSuperAdmin(request);

    const uid = String(request.data?.uid || "").trim();

    if (!uid || uid === request.auth.uid) {
      throw new HttpsError(
        "invalid-argument",
        "لا يمكن حذف هذا الحساب."
      );
    }

    const supervisorRef = db
      .collection("supervisors")
      .doc(uid);

    const supervisorSnapshot = await supervisorRef.get();

    if (!supervisorSnapshot.exists) {
      throw new HttpsError(
        "not-found",
        "المشرف غير موجود."
      );
    }

    const supervisorData = supervisorSnapshot.data();

    if (!isSupervisorRole(supervisorData.role)) {
      throw new HttpsError(
        "permission-denied",
        "الحساب المستهدف ليس حساب مشرف معتمداً."
      );
    }

    const targetUser = await auth.getUser(uid);
    const targetRole = targetUser.customClaims?.role;

    if (
      targetRole === ROLES.SUPER_ADMIN ||
      (
        targetRole &&
        !isSupervisorRole(targetRole)
      )
    ) {
      throw new HttpsError(
        "permission-denied",
        "لا يمكن حذف هذا الحساب."
      );
    }

    await auth.deleteUser(uid);
    await supervisorRef.delete();

    return {
      success: true,
      message: "تم حذف حساب المشرف.",
    };
  }
);


// ======================================
// ترحيل أدوار المشرفين القديمة
// training_manager -> supervisor
//
// ينفذها المشرف العام فقط.
// لا يحذف الحسابات ولا ينشئ حسابات جديدة.
// ======================================

exports.migrateSupervisorRoles = onCall(
  {
    ...callableOptions,
    timeoutSeconds: 540,
    memory: "1GiB",
  },
  async (request) => {
    requireSuperAdmin(request);

    const startAfterId = String(
      request.data?.startAfterId || ""
    ).trim();

    const requestedBatchSize = Number(
      request.data?.batchSize || 100
    );

    const batchSize = Math.min(
      Math.max(requestedBatchSize, 1),
      200
    );

    let query = db.collection("supervisors")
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
        skipped: 0,
        nextCursor: null,
        finished: true,
      };
    }

    let migrated = 0;
    let skipped = 0;

    for (const supervisorDoc of snapshot.docs) {
      const uid = supervisorDoc.id;
      const data = supervisorDoc.data();

      if (!isSupervisorRole(data.role)) {
        skipped++;
        continue;
      }

      try {
        const targetUser = await auth.getUser(uid);
        const targetRole = targetUser.customClaims?.role;

        if (
          targetRole === ROLES.SUPER_ADMIN ||
          (
            targetRole &&
            !isSupervisorRole(targetRole)
          )
        ) {
          skipped++;
          continue;
        }

        await auth.setCustomUserClaims(uid, {
          role: ROLES.SUPERVISOR,
        });

        await supervisorDoc.ref.update({
          role: ROLES.SUPERVISOR,
          updatedAt:
            admin.firestore.FieldValue.serverTimestamp(),
          updatedBy: request.auth.uid,
        });

        migrated++;

      } catch (error) {
        console.error(
          "Supervisor migration failed:",
          uid,
          error
        );

        skipped++;
      }
    }

    const lastDocument =
      snapshot.docs[snapshot.docs.length - 1];

    const finished = snapshot.size < batchSize;

    return {
      success: true,
      migrated,
      skipped,
      nextCursor: finished ? null : lastDocument.id,
      finished,
    };
  }
);


// ======================================
// تنظيف بيانات التجربة
//
// إجراء نهائي وخطير.
// المشرف العام فقط.
// ======================================

exports.cleanTestData = onCall(
  {
    ...callableOptions,
    timeoutSeconds: 540,
    memory: "1GiB",
  },
  async (request) => {
    requireSuperAdmin(request);

    if (
      request.data?.confirmation !==
      "DELETE_ALL_TEST_DATA"
    ) {
      throw new HttpsError(
        "failed-precondition",
        "لم يتم تأكيد عملية الحذف."
      );
    }

    const deletedCounts = {};

    // أولاً: قراءة جميع حسابات Auth قبل الحذف
    // لتجنب تخطي حسابات بسبب تغير صفحات النتائج.
    const authUsersToDelete = [];
    let pageToken;

    do {
      const result = await auth.listUsers(
        1000,
        pageToken
      );

      const matchingUsers = result.users.filter(user => {
        const role = user.customClaims?.role;

        if (role === ROLES.SUPER_ADMIN) return false;
        if (user.uid === request.auth.uid) return false;

        return (
          user.uid.startsWith("ems_") ||
          role === ROLES.EMPLOYEE ||
          role === ROLES.SUPERVISOR ||
          role === LEGACY_SUPERVISOR_ROLE
        );
      });

      authUsersToDelete.push(
        ...matchingUsers.map(user => user.uid)
      );

      pageToken = result.pageToken;

    } while (pageToken);

    // حذف الحسابات بعد اكتمال القراءة
    deletedCounts.authAccounts = 0;

    for (
      let index = 0;
      index < authUsersToDelete.length;
      index += 1000
    ) {
      const chunk = authUsersToDelete.slice(
        index,
        index + 1000
      );

      const deleteResult = await auth.deleteUsers(chunk);

      deletedCounts.authAccounts +=
        deleteResult.successCount;
    }

    // حذف بيانات النظام التجريبية
    const collectionsToClean = [
      "users",
      "supervisors",
      "courses",
      "registrations",
      "certificates",
      "employeeCredentials",
      "loginAttempts",
      "attendance",
      "activityLogs",
      "auditLogs",
      "operationLogs",
    ];

    for (const collectionName of collectionsToClean) {
      deletedCounts[collectionName] =
        await deleteCollection(collectionName);
    }

    return {
      success: true,
      deletedCounts,
      preserved: [
        "super_admin Auth accounts",
        "settings/systemConfig",
      ],
      message: "اكتملت عملية تنظيف بيانات التجربة.",
    };
  }
);
