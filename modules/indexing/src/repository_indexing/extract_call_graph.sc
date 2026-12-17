
import java.nio.file.{Files, Paths}
import java.nio.charset.StandardCharsets

def jsonString(value: String): String = {
  val escaped = value.flatMap {
    case '"'  => "\\\""
    case '\\' => "\\\\"
    case '\n' => "\\n"
    case '\r' => "\\r"
    case '\t' => "\\t"
    case c if c < ' ' => f"\\u${c.toInt}%04x"
    case c => c.toString
  }
  "\"" + escaped + "\""
}

@main def exec(cpgFile: String, outFile: String) = {
  importCpg(cpgFile)

  // Methods defined in source files
  val methods = cpg.method.l
    .filter(m =>
      m.filename != "<empty>" &&
      m.name != "<module>" &&
      !m.name.startsWith("<operator>") &&
      !m.name.startsWith("<") &&
      !m.name.endsWith(">")
    )
    .map(m =>
      (
        m.fullName,
        m.name,
        m.filename,
        m.lineNumber.getOrElse(-1),
        m.annotation.name.l
      )
    )
    .distinct

  val methodIds = methods.map(_._1).toSet

  // Normalize path separators
  def normalizePath(path: String): String =
    Option(path).getOrElse("")
      .replace("\\", "/")
      .stripPrefix("./")

  // Resolve a call target to an existing internal method ID
  def resolveTarget(target: String): Option[String] = {
    if (methodIds.contains(target)) {
      Some(target)
    } else {
      val normalizedTarget = normalizePath(target)

      val matches = methods.filter { method =>
        val methodFullName = normalizePath(method._1)

        normalizedTarget.endsWith("/" + methodFullName)
      }

      if (matches.size == 1) {
        Some(matches.head._1)
      } else {
        None
      }
    }
  }

  // Extract calls and filter iterator helper calls
  val calls = cpg.call.l.flatMap { c =>
    val caller = c.method

    if (caller != null && methodIds.contains(caller.fullName)) {
      val rawTarget = Option(c.methodFullName).getOrElse("")

      val isValidCall =
        rawTarget.nonEmpty &&
        rawTarget != "<unknownFullName>" &&
        !c.name.startsWith("<operator>") &&
        c.name != "__iter__" &&
        c.name != "__next__"

      if (isValidCall) {
        val target = resolveTarget(rawTarget).getOrElse(rawTarget)

        List((
          c.id.toString,
          caller.fullName,
          target,
          c.name,
          c.code,
          c.location.filename,
          c.lineNumber.getOrElse(-1)
        ))
      } else {
        List.empty
      }
    } else {
      List.empty
    }
  }.distinct

  // Create nodes for unresolved external targets
  val externalNodes = calls
    .filter(c => !methodIds.contains(c._3))
    .groupBy(_._3)
    .map { case (target, entries) =>
      (
        target,
        entries.head._4,
        "<external>",
        -1,
        List.empty[String]
      )
    }
    .toList

  val allMethods = methods ++ externalNodes

  // Create graph nodes
  val nodes = allMethods.map { method =>
    val kind =
      if (methodIds.contains(method._1)) "internal"
      else "external"

    val annotations = method._5.map(jsonString).mkString("[", ",", "]")
    s"""{"id":${jsonString(method._1)},"name":${jsonString(method._2)},"file":${jsonString(method._3)},"line":${method._4},"kind":${jsonString(kind)},"annotations":$annotations}"""
  }

  // Create graph edges
  val edges = calls.map { call =>
    val caller = call._2
    val callee = call._3
    val calleeKind =
      if (methodIds.contains(callee)) "internal"
      else "external"
    val callsite =
      s"""{"call_id":${jsonString(call._1)},"file":${jsonString(call._6)},"line":${call._7}}"""

    s"""{"source":${jsonString(caller)},"target":${jsonString(callee)},"caller":${jsonString(caller)},"callee":${jsonString(callee)},"call_name":${jsonString(call._4)},"code":${jsonString(call._5)},"file":${jsonString(call._6)},"line":${call._7},"call_id":${jsonString(call._1)},"callsite":$callsite,"kind":${jsonString(calleeKind)},"callee_kind":${jsonString(calleeKind)},"evidence":"Joern CPG call node"}"""
  }

  val json =
    s"""{"nodes":[${nodes.mkString(",")}],"edges":[${edges.mkString(",")}]}"""

  // Save JSON output
  val output = Paths.get(outFile).toAbsolutePath
  Files.createDirectories(output.getParent)
  Files.write(output, json.getBytes(StandardCharsets.UTF_8))

  // Validate graph edges
  val nodeIds = allMethods.map(_._1).toSet

  val invalidEdges = calls.count(call =>
    !nodeIds.contains(call._2) || !nodeIds.contains(call._3)
  )

  println(s"Internal methods: ${methods.size}")
  println(s"External nodes: ${externalNodes.size}")
  println(s"Call relationships: ${calls.size}")
  println(s"Invalid edges: $invalidEdges")
  println(s"Graph saved to: $output")
}
