package com.sesame.app.data

import com.sesame.app.domain.model.ExtractAnchor
import com.sesame.app.domain.model.ExtractAnswer
import com.sesame.app.domain.model.ExtractFrame
import com.sesame.app.domain.model.ExtractPlanOption
import com.sesame.app.domain.model.ExtractProbe
import com.sesame.app.domain.model.ExtractQuestion
import com.sesame.app.domain.model.ExtractRegionGrade
import com.sesame.app.domain.model.StrideCandidateOption

/**
 * Parser and answer encoder for the extractor's interactive JSON-lines
 * protocol. JSON is a subset of HOCON, so this uses [HoconSupport] and stays a
 * pure-JVM unit (no second parser in the app).
 */
internal object ExtractProtocol {
    /**
     * Parse one protocol frame line. Returns null for an empty line; throws on
     * malformed JSON or an unknown frame/question kind so a blocked backend is
     * never left waiting on an answer the app could not understand.
     */
    fun parseLine(line: String): ExtractFrame? {
        if (line.isBlank()) return null
        val root = HoconSupport.parseValue(line).asValueMap()
            ?: throw IllegalArgumentException("protocol line is not a JSON object")
        return when (val type = root["type"] as? String) {
            "ask" -> ExtractFrame.Ask(parseQuestion(root))
            "result" -> ExtractFrame.Result(
                exit = root.long("exit")?.toInt() ?: -1,
                documentPath = root["document_path"] as? String,
                error = root["error"] as? String,
            )
            else -> throw IllegalArgumentException("unknown protocol frame type: $type")
        }
    }

    private fun parseQuestion(map: Map<String, Any?>): ExtractQuestion {
        val id = map.long("id") ?: throw IllegalArgumentException("ask frame has no id")
        return when (val kind = map["kind"] as? String) {
            "sidecar" -> ExtractQuestion.Sidecar(
                id = id,
                image = map.string("image"),
                role = map.string("role"),
                reason = map.string("reason"),
                skipOutcome = map.string("skip_outcome"),
            )
            "lock_plan" -> ExtractQuestion.LockPlan(
                id = id,
                pageOffered = map["page_offered"] as? Boolean ?: false,
                options = map["options"].asValueList().orEmpty().map { parsePlan(it) },
            )
            "lock_source" -> ExtractQuestion.LockSource(
                id = id,
                anchorName = map["anchor_name"] as? String,
                anchor = map["anchor"].asValueMap()?.let(::parseAnchor),
                anchorGrade = parseGrade(map["anchor_grade"]),
            )
            "device" -> ExtractQuestion.Device(id)
            "soc_family" -> ExtractQuestion.SocFamily(
                id = id,
                options = map["options"].asValueList().orEmpty()
                    .mapNotNull { it as? String },
            )
            "stride" -> ExtractQuestion.Stride(
                id = id,
                release = map.string("release"),
                min = map.long("min") ?: 64L,
                max = map.long("max") ?: 8192L,
                rootMeasured = map.long("root_measured")?.toInt(),
                probe = map["probe"].asValueMap()?.let(::parseProbe),
            )
            else -> throw IllegalArgumentException("unknown question kind: $kind")
        }
    }

    private fun parsePlan(value: Any?): ExtractPlanOption {
        val map = value.asValueMap()
            ?: throw IllegalArgumentException("lock_plan option is not an object")
        return ExtractPlanOption(
            id = map.string("id"),
            label = map["label"] as? String ?: "",
            anchorName = map["anchor_name"] as? String,
            scratchSource = map["scratch_source"] as? String,
            conditioned = map["conditioned"] as? Boolean ?: false,
            grade = parseGrade(map["grade"]),
            anchor = map["anchor"].asValueMap()?.let(::parseAnchor),
            scratch = map.long("scratch"),
        )
    }

    private fun parseAnchor(map: Map<String, Any?>): ExtractAnchor? {
        val image = map.long("image") ?: return null
        val bytes = map.long("bytes") ?: return null
        val stride = map.long("stride") ?: return null
        return ExtractAnchor(image, bytes, stride)
    }

    private fun parseGrade(value: Any?): ExtractRegionGrade = when (value as? String) {
        "safe" -> ExtractRegionGrade.SAFE
        "review" -> ExtractRegionGrade.REVIEW
        "unsafe" -> ExtractRegionGrade.UNSAFE
        else -> throw IllegalArgumentException("unknown region grade: $value")
    }

    private fun parseProbe(map: Map<String, Any?>): ExtractProbe {
        val candidates = map["candidates"].asValueList().orEmpty().mapNotNull { item ->
            val candidate = item.asValueMap() ?: return@mapNotNull null
            val value = candidate.long("value")?.toInt() ?: return@mapNotNull null
            val votes = candidate.long("votes")?.toInt() ?: return@mapNotNull null
            val samples = candidate.long("samples")?.toInt() ?: return@mapNotNull null
            val objects = candidate.long("objects_per_slab")?.toInt() ?: return@mapNotNull null
            StrideCandidateOption(value, votes, samples, objects)
        }
        return ExtractProbe(
            candidates = candidates,
            rounds = map.long("rounds")?.toInt() ?: 0,
            samples = map.long("samples")?.toInt() ?: 0,
            gcd = map.long("gcd") ?: 0L,
            decided = map["decided"] as? Boolean ?: false,
        )
    }

    /** Encode one answer line for stdin: `{"id":N,"choice":...}`. */
    fun encodeAnswer(id: Long, answer: ExtractAnswer): String = buildString {
        append("{\"id\":").append(id).append(",\"choice\":")
        when (answer) {
            ExtractAnswer.Skip -> append("\"skip\"")
            is ExtractAnswer.Attach ->
                append("\"attach\",\"path\":\"").append(escape(answer.path)).append('"')
            is ExtractAnswer.Pick ->
                append('"').append(escape(answer.choice)).append('"')
            is ExtractAnswer.Value ->
                append("\"value\",\"value\":").append(answer.value)
            is ExtractAnswer.Text ->
                append("\"text\",\"text\":\"").append(escape(answer.text)).append('"')
        }
        append('}')
    }

    private fun escape(value: String): String = buildString {
        for (character in value) {
            when (character) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                else -> if (character < ' ') {
                    append("\\u").append(character.code.toString(16).padStart(4, '0'))
                } else {
                    append(character)
                }
            }
        }
    }

    private fun Map<String, Any?>.string(key: String): String =
        this[key] as? String ?: throw IllegalArgumentException("missing string field: $key")

    private fun Map<String, Any?>.long(key: String): Long? = when (val value = this[key]) {
        is Number -> value.toLong()
        is String -> value.toLongOrNull()
            ?: value.removePrefix("0x").removePrefix("0X").toLongOrNull(16)
        else -> null
    }
}
