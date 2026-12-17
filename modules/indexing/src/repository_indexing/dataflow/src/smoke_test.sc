
import java.nio.file.{Files, Paths}
import java.util.regex.Pattern
import scala.jdk.CollectionConverters.*

@main def exec(inputPath: String, outputDir: String, selectorsPath: String) = {

    // 1. Import Java project
    importCode.java(inputPath)
    run.ossdataflow

    val methods = cpg.method.l

    val outputPath = Paths.get(outputDir)
    Files.createDirectories(outputPath)

    // 2. Export PDG for every method
    var exported = 0

    methods.zipWithIndex.foreach { case (method, index) =>
        val pdg = method.dotPdg.l.headOption.getOrElse("")

        if (pdg.nonEmpty) {
            val fileName = f"method_$index%04d.pdg.dot"
            Files.writeString(outputPath.resolve(fileName), pdg)
            exported += 1
        }
    }

    // 3. Export method information
    val methodInfo = methods.zipWithIndex.map {
        case (method, index) =>
            s"$index\t${method.name}\t${method.fullName}"
    }

    Files.writeString(
        outputPath.resolve("methods.tsv"),
        methodInfo.mkString(System.lineSeparator())
    )

    // 4. Export Call nodes and their arguments
    def clean(value: String): String =
        Option(value).getOrElse("")
            .replace("\t", " ")
            .replace("\n", " ")
            .replace("\r", " ")

    val calls = cpg.call.l

    val callInfo = calls.map { call =>

        val arguments = call.argument.l.map { arg =>
            s"${arg.argumentIndex}:${arg.id}:${clean(arg.code)}"
        }.mkString(" || ")
        val caller = Option(call.method).map(_.fullName).getOrElse("")
        val filename = Option(call.location).map(_.filename).getOrElse("")

        s"${call.id}\t${clean(call.name)}\t${clean(call.methodFullName)}\t${clean(call.code)}\t${call.lineNumber.getOrElse(-1)}\t$arguments\t${clean(caller)}\t${clean(filename)}"
    }

    Files.writeString(
        outputPath.resolve("calls.tsv"),
        (
            "call_id\tname\tmethod_full_name\tcode\tline\targuments\tcaller_method_full_name\tfilename" +
            System.lineSeparator() +
            callInfo.mkString(System.lineSeparator())
        )
    )

    // Map each actual call argument to the callee parameter with the same CPG index.
    // This records argument/parameter links from the CPG rather than matching names.
    val argumentMappings = calls.flatMap { call =>
        val caller = Option(call.method).map(_.fullName).getOrElse("")
        val targetMethods = methods.filter { method =>
            method.fullName == call.methodFullName && method.filename != "<empty>"
        }
        targetMethods.flatMap { callee =>
            val parameters = callee.parameter.l
            call.argument.l.flatMap { argument =>
                parameters.filter(_.index == argument.argumentIndex).map { parameter =>
                    (
                        call.id.toString,
                        caller,
                        callee.fullName,
                        Option(call.location).map(_.filename).getOrElse(""),
                        call.lineNumber.getOrElse(-1),
                        argument.argumentIndex,
                        argument.id.toString,
                        clean(argument.code),
                        parameter.id.toString,
                        clean(parameter.name),
                        parameter.index,
                        parameter.lineNumber.getOrElse(callee.lineNumber.getOrElse(-1))
                    )
                }
            }
        }
    }
    val argumentMappingRows = argumentMappings.map { row =>
        s"${row._1}\t${clean(row._2)}\t${clean(row._3)}\t${clean(row._4)}\t${row._5}\t${row._6}\t${row._7}\t${row._8}\t${row._9}\t${row._10}\t${row._11}\t${row._12}"
    }
    Files.writeString(
        outputPath.resolve("argument_mappings.tsv"),
        ("call_id\tcaller_method_full_name\tcallee_method_full_name\tfilename\tcall_line\targument_index\targument_id\targument_code\tparameter_id\tparameter_name\tparameter_index\tparameter_line" +
            System.lineSeparator() + argumentMappingRows.mkString(System.lineSeparator()))
    )

    // Read source and sink selectors generated from the JSON registry.
    // Joern's whole-program query can follow flows across method boundaries.
    val selectorRows = Files.readAllLines(Paths.get(selectorsPath)).asScala
        .filter(_.nonEmpty)
        .map(_.split("\t", -1))
    val sourcePatterns = selectorRows
        .filter(row => row.length >= 2 && row(0) == "source")
        .map(row => Pattern.compile(row(1))).toList
    val parameterAnnotationNames = selectorRows
        .filter(row => row.length >= 2 && row(0) == "parameter_annotation")
        .flatMap(row => row(1).split(",").filter(_.nonEmpty))
        .map(_.split("\\.").last).toSet
    val annotatedParameters = cpg.method.l.flatMap { method =>
        method.parameter.l.flatMap { parameter =>
            val annotations = parameter.annotation.name.l.filter { annotation =>
                parameterAnnotationNames.contains(annotation.split("\\.").last)
            }
            if (annotations.nonEmpty) {
                List((parameter.id, parameter.name, method.fullName, method.filename,
                    parameter.lineNumber.getOrElse(method.lineNumber.getOrElse(-1)),
                    method.lineNumber.getOrElse(-1), annotations))
            } else List.empty
        }
    }
    val parameterInfo = annotatedParameters.map { row =>
        s"${row._1}\t${row._2}\t${row._3}\t${row._4}\t${row._5}\t${row._6}\t${row._7.mkString(",")}"
    }
    Files.writeString(
        outputPath.resolve("parameters.tsv"),
        ("parameter_id\tname\tmethod_full_name\tfilename\tparameter_line\tmethod_line\tannotations" +
            System.lineSeparator() + parameterInfo.mkString(System.lineSeparator()))
    )
    val sinkSelectors = selectorRows
        .filter(row => row.length >= 4 && row(0) == "sink")
        .map { row =>
            val indices = row(2).split(",").filter(_.nonEmpty).map(_.toInt).toSet
            val minimum = if (row(3).nonEmpty) Some(row(3).toInt) else None
            (Pattern.compile(row(1)), indices, minimum)
        }.toList

    def matchesAny(methodFullName: String, patterns: List[Pattern]): Boolean =
        patterns.exists(_.matcher(methodFullName).find())

    val sourceIds = cpg.call.l
        .filter(call => matchesAny(call.methodFullName, sourcePatterns))
        .map(_.id).toSet
    val sinkIds = cpg.call.l.flatMap { call =>
        call.argument.l.filter { argument =>
            sinkSelectors.exists { case (pattern, indices, minimum) =>
                pattern.matcher(call.methodFullName).find() &&
                    (indices.contains(argument.argumentIndex) ||
                        minimum.exists(argument.argumentIndex >= _))
            }
        }
    }.map(_.id).toSet

    val sources = cpg.call.filter(call => sourceIds.contains(call.id))
    val sinks = cpg.call.argument.filter(argument => sinkIds.contains(argument.id))
    val interproceduralFlows = sinks.reachableByFlows(sources)
    // Serialize before traversing again; Joern traversals are lazy and can be
    // consumed by a previous .l/.size call.
    val interproceduralFlowJson = interproceduralFlows.toJsonPretty
    val interproceduralFlowCount =
        "\"elements\"".r.findAllIn(interproceduralFlowJson).length
    Files.writeString(
        outputPath.resolve("interprocedural_flows.json"),
        interproceduralFlowJson
    )

    val parameterSourceIds = annotatedParameters.map(_._1).toSet
    val parameterSources = cpg.method.parameter.filter(parameter =>
        parameterSourceIds.contains(parameter.id)
    )
    val parameterFlowJson = cpg.call.argument
        .filter(argument => sinkIds.contains(argument.id))
        .reachableByFlows(parameterSources)
        .toJsonPretty
    val parameterFlowCount =
        "\"elements\"".r.findAllIn(parameterFlowJson).length
    Files.writeString(outputPath.resolve("parameter_flows.json"), parameterFlowJson)

    // Final summary
    println("\n========== EXTRACTION SUMMARY ==========")
    println(s"Total methods: ${methods.size}")
    println(s"PDG files exported: $exported")
    println(s"Total calls exported: ${calls.size}")
    println(s"Registry-matched call-result flows: $interproceduralFlowCount")
    println(s"Registry-matched annotated-parameter flows: $parameterFlowCount")
    println(s"Output directory: $outputDir")
}
