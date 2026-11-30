
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue, Timestamp } = require("firebase-admin/firestore");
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

function employeeEmail(id) {
  return `emp-${id}@ems-courses.invalid`;
}

function rateLimitId(id) {
  return crypto.createHash("sha256").update(id).digest("hex");
}

exports.startEmployeeMigration = onCall(
  {
    region: REGION,
    enforceAppCheck: true,
    maxInstances: 10
  },
  async (request) => {
    const militaryId = normalizeMilitaryId(request.data?.militaryId);
    const accessCode = String(request.data?.accessCode || "").trim();

    if (!/^[0-9]{3,20}$/.test(militaryId) ||
        accessCode.length < 1 ||
        accessCode.length > 100) {
      throw new HttpsError(
        "invalid-argument",
        "يرجى إدخال الرقم العسكري وكود الدخول بصورة صحيحة."
      );
    }

    const attemptRef = db.collection("migrationAttempts")
      .doc(rateLimitId(militaryId));

    // حماية من المحاولات المتكررة
    const attemptResult = await db.runTransaction(async (tx) => {
      const snap = await tx.get(attemptRef);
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

      tx.set(attemptRef, {
        attempts: attempts + 1,
        windowStart: Timestamp.fromMillis(windowStart),
        updatedAt: FieldValue.serverTimestamp()
      });

      return true;
    });

    if (!attemptResult) {
      throw new HttpsError(
        "resource-exhausted",
        "تم تجاوز عدد المحاولات. حاول بعد 15 دقيقة."
      );
    }

    const userRef = db.collection("users").doc(militaryId);
    const userSnap = await userRef.get();

    if (!userSnap.exists) {
      throw new HttpsError(
        "permission-denied",
        "بيانات الدخول غير صحيحة أو الحساب غير متاح."
      );
    }

    const employee = userSnap.data();

    if (
      String(employee.accessCode || "") !== accessCode ||
      employee.status === "inactive"
    ) {
      throw new HttpsError(
        "permission-denied",
        "بيانات الدخول غير صحيحة أو الحساب غير متاح."
      );
    }

    const email = employeeEmail(militaryId);
    let authUser;

    try {
      try {
        authUser = await auth.getUserByEmail(email);

        if (authUser.customClaims?.employeeId !== militaryId) {
          throw new HttpsError(
            "already-exists",
            "يوجد تعارض في ربط الحساب. يرجى مراجعة الإدارة."
          );
        }
      } catch (error) {
        if (error.code !== "auth/user-not-found") {
          throw error;
        }

        const temporaryPassword = crypto.randomBytes(32).toString("hex");

        authUser = await auth.createUser({
          email,
          password: temporaryPassword,
          displayName: String(
            employee.name || employee.fullName || militaryId
          ),
          disabled: false
        });
      }

      await auth.setCustomUserClaims(authUser.uid, {
        role: "employee",
        employeeId: militaryId
      });

      await userRef.set({
        authUid: authUser.uid,
        migrationStatus: "pending_password_setup",
        migrationStartedAt: FieldValue.serverTimestamp()
      }, { merge: true });

      const customToken = await auth.createCustomToken(authUser.uid);

      // تصفير محاولات الدخول بعد النجاح
      await attemptRef.delete();

      return {
        success: true,
        customToken,
        employeeId: militaryId,
        requiresPasswordSetup: true,
        message: "تم التحقق بنجاح. أكمل إعداد كلمة المرور الجديدة."
      };

    } catch (error) {
      if (error instanceof HttpsError) {
        throw error;
      }

      console.error("Employee migration error:", error);

      throw new HttpsError(
        "internal",
        "تعذر إكمال التحقق حالياً. يرجى المحاولة لاحقاً أو مراجعة الإدارة."
      );
    }
  }
);
