package com.sesame.app.data

/**
 * Wire protocol for the post-W1 carrier-node picker over the native's stdio
 * channel. Mirrors `src/core/support/run_state.{hpp,cpp}`:
 *
 *   native -> app: "\x1eGLK_CARRIER_REQ <auto1> <auto2>\n"
 *   app -> native: "\x1eGLK_CARRIER_PICK <path1> <path2>\n" | "\x1eGLK_CARRIER_AUTO\n"
 *
 * The automatic pair is both the preselect hint and the fail-safe default.
 */
object CarrierSelectionProtocol {
    private const val Esc = "\u001e"
    const val RequestPrefix = "${Esc}GLK_CARRIER_REQ "
    const val AutoLine = "${Esc}GLK_CARRIER_AUTO\n"
    private const val PickPrefix = "${Esc}GLK_CARRIER_PICK "

    data class Request(val autoFirst: String?, val autoSecond: String?)

    fun isRequest(line: String): Boolean = line.startsWith(RequestPrefix)

    fun validPath(path: String): Boolean =
        path.length in 2..255 && path.startsWith("/") &&
            path.none { it <= ' ' || it == '\u007f' }

    fun parseRequest(line: String): Request? {
        if (!isRequest(line)) return null
        val rest = line.removePrefix(RequestPrefix).trimEnd('\r')
        val parts = rest.split(' ')
        if (parts.size != 2) return Request(null, null)
        return Request(
            parts[0].takeIf(::validPath),
            parts[1].takeIf(::validPath),
        )
    }

    fun autoPaths(request: Request?): List<String> =
        listOfNotNull(request?.autoFirst, request?.autoSecond)

    /** Null when the paths are not exactly two absolute node paths. */
    fun pickLine(paths: List<String>?): String? {
        if (paths == null || paths.size != 2) return null
        if (!validPath(paths[0]) || !validPath(paths[1])) return null
        return "$PickPrefix${paths[0]} ${paths[1]}\n"
    }

    fun replyLine(paths: List<String>?): String = pickLine(paths) ?: AutoLine
}
