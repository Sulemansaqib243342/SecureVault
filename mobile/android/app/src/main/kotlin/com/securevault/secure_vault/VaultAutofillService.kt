package com.securevault.secure_vault

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillContext
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi

@RequiresApi(Build.VERSION_CODES.O)
class VaultAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val contexts = request.fillContexts
        if (contexts.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val structure = contexts.last().structure
        val parsedFields = mutableMapOf<String, AutofillId>()
        traverseStructure(structure, parsedFields)

        val usernameId = parsedFields["username"] ?: parsedFields["email"]
        val passwordId = parsedFields["password"]

        if (usernameId == null && passwordId == null) {
            callback.onSuccess(null)
            return
        }

        try {
            val responseBuilder = FillResponse.Builder()
            val packageName = applicationContext.packageName

            val remoteView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "🔑 Autofill with SecureVault")
            }

            val authIntent = Intent(applicationContext, MainActivity::class.java).apply {
                action = "com.securevault.ACTION_AUTOFILL"
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }

            val pendingIntent = PendingIntent.getActivity(
                applicationContext,
                1001,
                authIntent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val targetId = usernameId ?: passwordId!!
            responseBuilder.setAuthentication(
                arrayOf(targetId),
                pendingIntent.intentSender,
                remoteView
            )

            callback.onSuccess(responseBuilder.build())
        } catch (e: Exception) {
            callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private fun traverseStructure(structure: AssistStructure, fields: MutableMap<String, AutofillId>) {
        val windowNodes = structure.run {
            (0 until windowNodeCount).map { getWindowNodeAt(it) }
        }
        for (window in windowNodes) {
            traverseNode(window.rootViewNode, fields)
        }
    }

    private fun traverseNode(node: AssistStructure.ViewNode, fields: MutableMap<String, AutofillId>) {
        val hints = node.autofillHints
        val id = node.autofillId

        if (id != null) {
            if (hints != null) {
                for (h in hints) {
                    val lower = h.lowercase()
                    if (lower.contains("user") || lower.contains("email")) fields["username"] = id
                    if (lower.contains("password")) fields["password"] = id
                }
            }
            val idEntry = node.idEntry?.lowercase() ?: ""
            val hint = node.hint?.lowercase() ?: ""

            if (idEntry.contains("user") || idEntry.contains("email") || hint.contains("email") || hint.contains("user")) {
                fields["username"] = id
            }
            if (idEntry.contains("pass") || hint.contains("password") || hint.contains("pin")) {
                fields["password"] = id
            }
        }

        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), fields)
        }
    }
}
