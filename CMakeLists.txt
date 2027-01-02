#
# Defines fc library target.

CMAKE_MINIMUM_REQUIRED( VERSION 3.16 FATAL_ERROR )
PROJECT( fc )

set( CMAKE_CXX_STANDARD 20 )
SET( CMAKE_CXX_STANDARD_REQUIRED ON )

if( "${CMAKE_CXX_COMPILER_ID}" MATCHES "^(Apple)?Clang|GNU$" )
  set( CMAKE_CXX_EXTENSIONS ON ) # for __int128 support
else( "${CMAKE_CXX_COMPILER_ID}" MATCHES "^(Apple)?Clang|GNU$" )
  set( CMAKE_CXX_EXTENSIONS OFF )
endif( "${CMAKE_CXX_COMPILER_ID}" MATCHES "^(Apple)?Clang|GNU$" )

MESSAGE(STATUS "Configuring project fc located in: ${CMAKE_CURRENT_SOURCE_DIR}")
SET( CMAKE_AUTOMOC OFF )

# Setup module path to make visible used CMake extensions
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/GitVersionGen")
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/CMakeModules")

INCLUDE(GetPrerequisites)
INCLUDE(GetGitRevisionDescription)
INCLUDE(CheckLibraryExists)

get_git_head_revision(GIT_REFSPEC FC_GIT_REVISION_SHA)
get_git_unix_timestamp(FC_GIT_REVISION_UNIX_TIMESTAMP)

SET( DEFAULT_HEADER_INSTALL_DIR include/\${target} )
SET( DEFAULT_LIBRARY_INSTALL_DIR lib/ )
SET( DEFAULT_EXECUTABLE_INSTALL_DIR bin/ )
SET( CMAKE_DEBUG_POSTFIX _debug )
SET( BUILD_SHARED_LIBS NO )

set(platformBitness 32)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(platformBitness 64)
endif()

SET(BOOST_COMPONENTS)
LIST(APPEND BOOST_COMPONENTS coroutine thread date_time filesystem system program_options chrono unit_test_framework context iostreams regex)
# boost::endian is also required, but FindBoost can't handle header-only libs
SET( Boost_USE_STATIC_LIBS ON CACHE STRING "ON or OFF" )

# Configure secp256k1-zkp
if ( TRUE )
    # Build directly from source (no autotools required)
    set( SECP256K1_DIR "${CMAKE_CURRENT_SOURCE_DIR}/vendor/secp256k1-zkp" )

    file( GLOB SECP256K1_SOURCES "${SECP256K1_DIR}/src/secp256k1.c" )
    add_library( secp256k1 ${SECP256K1_SOURCES} )

    target_include_directories( secp256k1 PRIVATE "${SECP256K1_DIR}" PUBLIC "${SECP256K1_DIR}/include" )

    set( SECP256K1_BUILD_DEFINES
        USE_FIELD_10X26
        USE_FIELD_INV_BUILTIN
        USE_NUM_NONE
        USE_SCALAR_8X32
        USE_SCALAR_INV_BUILTIN )
    set_target_properties( secp256k1 PROPERTIES COMPILE_DEFINITIONS "${SECP256K1_BUILD_DEFINES}" LINKER_LANGUAGE C )
endif()
# Direct source build (no autotools required in minimal environment)
# End configure secp256k1-zkp

# Configure editline
set( EDITLINE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/vendor/editline" )

file( GLOB EDITLINE_SOURCES "${EDITLINE_DIR}/src/complete.c" "${EDITLINE_DIR}/src/editline.c" "${EDITLINE_DIR}/src/sysunix.c" )
add_library( editline ${EDITLINE_SOURCES} )

target_include_directories( editline PRIVATE "${EDITLINE_DIR}" PUBLIC "${EDITLINE_DIR}/include" )
target_compile_definitions( editline PRIVATE _DEFAULT_SOURCE _POSIX_C_SOURCE=200809L )
# End configure editline

IF( WIN32 )
  MESSAGE(STATUS "Configuring fc to build on Win32")

  set( RPCRT4 rpcrt4 )

  #boost
  if ($ENV{BOOST_ROOT})
    SET(BOOST_ROOT $ENV{BOOST_ROOT})
  endif()

  set(Boost_USE_DEBUG_PYTHON ON)
  set(Boost_USE_MULTITHREADED ON)
  set(BOOST_ALL_DYN_LINK OFF) # force dynamic linking for all libraries

  LIST(APPEND PLATFORM_SPECIFIC_LIBS ws2_32 crypt32 mswsock userenv)

  # iphlpapi.lib
ENDIF(WIN32)

set(Boost_DIR "${CMAKE_CURRENT_SOURCE_DIR}/CMakeModules/Boost")
FIND_PACKAGE(Boost CONFIG COMPONENTS ${BOOST_COMPONENTS} )

IF(NOT WIN32)
  MESSAGE(STATUS "Configuring fc to build on Unix/Apple")

  IF(NOT APPLE AND NOT "${CMAKE_SYSTEM_NAME}" STREQUAL "OpenBSD")
    SET(rt_library rt )
  ENDIF(NOT APPLE AND NOT "${CMAKE_SYSTEM_NAME}" STREQUAL "OpenBSD")
ENDIF(NOT WIN32)

IF($ENV{OPENSSL_ROOT_DIR})
  set(OPENSSL_ROOT_DIR $ENV{OPENSSL_ROOT_DIR} )
  set(OPENSSL_INCLUDE_DIR ${OPENSSL_ROOT_DIR}/include)
  message(STATUS "Setting up OpenSSL root and include vars to ${OPENSSL_ROOT_DIR}, ${OPENSSL_INCLUDE_DIR}")
ENDIF()

IF( LIBCXX_HAVE_CXX_ATOMICS_WITH_LIB )
    LIST( APPEND PLATFORM_SPECIFIC_LIBS atomic )
ENDIF( LIBCXX_HAVE_CXX_ATOMICS_WITH_LIB )

find_package(OpenSSL REQUIRED)

set( fc_sources
     src/popcount.cpp
     src/variant.cpp
     src/exception.cpp
     src/variant_object.cpp
     src/static_variant.cpp
     src/thread/thread.cpp
     src/thread/thread_specific.cpp
     src/thread/future.cpp
     src/thread/task.cpp
     src/thread/spin_lock.cpp
     src/thread/spin_yield_lock.cpp
     src/thread/mutex.cpp
     src/thread/parallel.cpp
     src/thread/non_preemptable_scope_check.cpp
     src/asio.cpp
     src/string.cpp
     src/stacktrace.cpp
     src/time.cpp
     src/utf8.cpp
     src/io/iostream.cpp
     src/io/datastream.cpp
     src/io/buffered_iostream.cpp
     src/io/fstream.cpp
     src/io/sstream.cpp
     src/io/json.cpp
     src/io/varint.cpp
     src/filesystem.cpp
     src/interprocess/signals.cpp
     src/interprocess/file_mapping.cpp
     src/rpc/cli.cpp
     src/rpc/state.cpp
     src/rpc/websocket_api.cpp
     src/log/log_message.cpp
     src/log/logger.cpp
     src/log/appender.cpp
     src/log/console_appender.cpp
     src/log/file_appender.cpp
     src/log/gelf_appender.cpp
     src/log/logger_config.cpp
     src/crypto/_digest_common.cpp
     src/crypto/openssl.cpp
     src/crypto/aes.cpp
     src/crypto/crc.cpp
     src/crypto/city.cpp
     src/crypto/base58.cpp
     src/crypto/base64.cpp
     src/crypto/bigint.cpp
     src/crypto/hex.cpp
     src/crypto/sha1.cpp
     src/crypto/ripemd160.cpp
     src/crypto/hash160.cpp
     src/crypto/sha256.cpp
     src/crypto/sha224.cpp
     src/crypto/sha384.cpp
     src/crypto/sha3_256.cpp
     src/crypto/sha512.cpp
     src/crypto/elliptic_common.cpp
     src/crypto/elliptic_impl_priv.cpp
     src/crypto/elliptic_secp256k1.cpp
     src/crypto/rand.cpp
     src/crypto/mldsa.cpp
     src/crypto/mlkem.cpp
     src/crypto/hybrid.cpp
     src/crypto/aes_gcm.cpp
     src/crypto/argon2id.cpp
     vendor/argon2/src/argon2.c
     vendor/argon2/src/core.c
     vendor/argon2/src/encoding.c
     vendor/argon2/src/thread.c
     vendor/argon2/src/ref.c
     vendor/argon2/src/blake2/blake2b.c
     src/crypto/pq_types.cpp
     src/crypto/pq_verifier.cpp
      src/crypto/bech32m.cpp
     src/io/pq_format.cpp
     src/network/tcp_socket.cpp
     src/network/udp_socket.cpp
     src/network/http/http_connection.cpp
     src/network/http/websocket.cpp
     src/network/ip.cpp
     src/network/rate_limiting.cpp
     src/network/resolve.cpp
     src/network/url.cpp
     src/compress/zlib.cpp
     )

if( FC_PQ_SLHDSA_AGILITY )
  list(APPEND fc_sources src/crypto/slhdsa.cpp)
endif()

file( GLOB_RECURSE fc_headers ${CMAKE_CURRENT_SOURCE_DIR} *.hpp *.h )

set( sources
  ${fc_sources}
)

configure_file("${CMAKE_CURRENT_SOURCE_DIR}/src/git_revision.cpp.in" "${CMAKE_CURRENT_BINARY_DIR}/git_revision.cpp" @ONLY)
list(APPEND sources "${CMAKE_CURRENT_BINARY_DIR}/git_revision.cpp")
list(APPEND sources ${fc_headers})

add_subdirectory( vendor/websocketpp EXCLUDE_FROM_ALL )

add_library( fc ${sources} )
install( DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/" DESTINATION include )

# begin editline stuff
if(WIN32)
  target_compile_definitions( fc PRIVATE _CRT_NONSTDC_NO_DEPRECATE )
else(WIN32)
  target_compile_definitions( fc PRIVATE HAVE_EDITLINE )
  set( editline_libraries editline )
endif(WIN32)
# end editline stuff

IF(WIN32)
  target_compile_definitions(fc PUBLIC WIN32 NOMINMAX _WIN32_WINNT=0x0501 _CRT_SECURE_NO_WARNINGS
    _SCL_SERCURE_NO_WARNINGS
    # Needed to disable MSVC autolinking feature (#pragma comment)
    BOOST_ALL_NO_LIB
    # The current version of websockets doesn't correctly guess what 'chrono' implementation boost::asio uses
    # on the recommended build platform of VC++12/boost_1.58.  Force it here until websocket gets their
    # autodetecting code to do the right thing.
    _WEBSOCKETPP_CPP11_CHRONO_
  )
  if( MSVC )
    # Activate C++ exception handling, assume extern C calls don't throw
    # Add /U options to be sure settings specific to dynamic boost link are ineffective
    target_compile_options(fc PUBLIC /EHsc /UBOOST_ALL_DYN_LINK /UBOOST_LINKING_PYTHON /UBOOST_DEBUG_PYTHON)
  elseif( MINGW )
     # Put MinGW specific compiler settings here
  endif()
ELSE()
  SET(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=c99 -Wall")

  IF(APPLE)
    SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -stdlib=libc++ -Wall -fvisibility-inlines-hidden -fvisibility=hidden")
  ELSE()
    if( NOT "${CMAKE_CXX_COMPILER_ID}" STREQUAL "Clang" )
      target_compile_options(fc PUBLIC -Wall -fnon-call-exceptions)
    endif()
    SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -fnon-call-exceptions")

    if( "${CMAKE_CXX_COMPILER_ID}" STREQUAL "Clang" )
        if( CMAKE_CXX_COMPILER_VERSION VERSION_EQUAL 4.0.0 OR CMAKE_CXX_COMPILER_VERSION VERSION_GREATER 4.0.0 )
            set( CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-invalid-partial-specialization" )
        endif()
    endif()
  ENDIF()
ENDIF()

IF(APPLE)
  # As of 10.10 yosemite, the OpenSSL static libraries shipped with os x have a dependency
  # on zlib, so any time you link in openssl you also need to link zlib.  .  We really want to detect whether openssl was configured with the --no-zlib
  # option or not when it was built, but that's difficult to do in practice, so we
  # just always try to link it in on mac.
  find_package( ZLIB REQUIRED )
ELSE(APPLE)
  find_package( ZLIB )
ENDIF(APPLE)

if( ZLIB_FOUND )
  MESSAGE( STATUS "zlib found" )
  target_include_directories(fc PUBLIC ${ZLIB_INCLUDE_DIRS})
  add_definitions( -DHAS_ZLIB )
else()
  MESSAGE( STATUS "zlib not found" )
  set( ZLIB_LIBRARIES "" )
endif( ZLIB_FOUND )

# This will become unnecessary once we update to websocketpp which fixes upstream issue #395
SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DWEBSOCKETPP_STRICT_MASKING")

SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DBOOST_ASIO_HAS_STD_CHRONO")

OPTION( LOG_LONG_API "Log long API calls over websocket (ON OR OFF)" ON )
MESSAGE( STATUS "LOG_LONG_API: ${LOG_LONG_API}" )
if( LOG_LONG_API )
  SET( LOG_LONG_API_MAX_MS 1000 CACHE STRING "Max API execution time in ms" )
  SET( LOG_LONG_API_WARN_MS 750 CACHE STRING "API execution time in ms at which to warn" )
  MESSAGE( STATUS "     " )
  MESSAGE( STATUS "     LOGGING LONG API CALLS" )
  MESSAGE( STATUS "          MAX  MS: ${LOG_LONG_API_MAX_MS}" )
  MESSAGE( STATUS "          WARN MS: ${LOG_LONG_API_WARN_MS}" )
  MESSAGE( STATUS "     " )
  SET( CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DLOG_LONG_API -DLOG_LONG_API_MAX_MS=${LOG_LONG_API_MAX_MS} -DLOG_LONG_API_WARN_MS=${LOG_LONG_API_WARN_MS}" )
  SET( CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DLOG_LONG_API -DLOG_LONG_API_MAX_MS=${LOG_LONG_API_MAX_MS} -DLOG_LONG_API_WARN_MS=${LOG_LONG_API_WARN_MS}" )
endif()

OPTION( FC_PQ_IMPL "PQ crypto backend: openssl (default, FIPS-aligned), liboqs, aws-lc" openssl )
OPTION( FC_PQ_REQUIRE_DUAL_VERIFIER "Require dual verifier for consensus (fail if not available)" ON )
OPTION( FC_PQ_SLHDSA_AGILITY "SLH-DSA as crypto-agility slot only; excluded from default consensus build" OFF )
MESSAGE( STATUS "FC_PQ_IMPL: ${FC_PQ_IMPL}" )
MESSAGE( STATUS "FC_PQ_REQUIRE_DUAL_VERIFIER: ${FC_PQ_REQUIRE_DUAL_VERIFIER}" )
MESSAGE( STATUS "FC_PQ_SLHDSA_AGILITY: ${FC_PQ_SLHDSA_AGILITY}" )

# These macros change the layout of classes declared in fc's public headers
# (fc::mlkem_encapsulation_key, fc::mlkem_decapsulation_key and
# fc::mldsa87_private_key carry cached EVP_PKEY members under the OpenSSL and
# AWS-LC backends). They must be visible to every translation unit that
# includes those headers, so they are collected here and published on the fc
# target with target_compile_definitions( fc PUBLIC ... ) below instead of
# being written to this directory's CMAKE_CXX_FLAGS, which reaches only fc and
# its subdirectories. A sibling library that compiled without the macro would
# construct a shorter object than fc destroys, and the destructor would free a
# pointer that was never a heap chunk.
set( FC_PQ_PUBLIC_DEFINES "" )

if( FC_PQ_REQUIRE_DUAL_VERIFIER )
  list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_REQUIRE_DUAL_VERIFIER )
endif()

if( FC_PQ_SLHDSA_AGILITY )
  list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_SLHDSA_AGILITY )
endif()

# Boost version floor for BTS-PQ-1 (must match parent CMakeLists.txt)
if(Boost_VERSION VERSION_LESS 1.83)
  message(FATAL_ERROR "Boost version must be at least 1.83 for BTS-PQ-1 (found ${Boost_VERSION}).")
endif()
message(STATUS "Boost version: ${Boost_VERSION} (floor 1.83 for BTS-PQ-1)")

if( FC_PQ_IMPL STREQUAL "openssl" )
  find_package(OpenSSL 3.5 REQUIRED)
  message(STATUS "OpenSSL version: ${OPENSSL_VERSION}")
  list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_OPENSSL )
  
  # Also find liboqs for dual verification if explicitly requested.
  # OQS_ROOT_DIR can be set via -DOQS_ROOT_DIR=<path> on the cmake command line.
  # Default to liboqs 0.17.0 (FIPS 204 ML-DSA-87) if available; liboqs 0.11.0
  # lacks ML-DSA-87 and only has pre-standard Dilithium.
  # Only enable liboqs backend when both FC_PQ_REQUIRE_DUAL_VERIFIER is ON
  # AND OQS_ROOT_DIR is set (explicitly or via default) AND liboqs is found.
  # This prevents accidental dual-verifier activation from system-installed liboqs
  # which may have incompatible ML-DSA-87 implementation.
  if( FC_PQ_REQUIRE_DUAL_VERIFIER AND NOT DEFINED OQS_ROOT_DIR )
    # Check for liboqs 0.17.0 (FIPS 204 ML-DSA-87) in the tooling directory.
    if( EXISTS "/workspace/tooling/liboqs_install_017/include/oqs/oqsconfig.h" )
      set( OQS_ROOT_DIR "/workspace/tooling/liboqs_install_017" CACHE PATH "liboqs 0.17.0 install path for dual verification" FORCE )
      message(STATUS "FC_PQ_REQUIRE_DUAL_VERIFIER=ON: defaulting OQS_ROOT_DIR to liboqs 0.17.0 at ${OQS_ROOT_DIR}")
    else()
      message(WARNING "FC_PQ_REQUIRE_DUAL_VERIFIER=ON but no liboqs 0.17.0 found; will attempt AWS-LC backend")
    endif()
  endif()

  if( FC_PQ_REQUIRE_DUAL_VERIFIER AND DEFINED OQS_ROOT_DIR AND NOT OQS_ROOT_DIR STREQUAL "" )
    find_path( OQS_INCLUDE_DIR oqs/oqsconfig.h PATHS ${OQS_ROOT_DIR}/include )
    find_library( OQS_LIBRARY oqs PATHS ${OQS_ROOT_DIR}/lib )
    if( OQS_INCLUDE_DIR AND OQS_LIBRARY )
      message(STATUS "liboqs found for dual verification (at ${OQS_ROOT_DIR})")
      list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_LIBOQS )
    else()
      message(FATAL_ERROR "OQS_ROOT_DIR set to '${OQS_ROOT_DIR}' but liboqs not found there")
    endif()
  elseif( FC_PQ_REQUIRE_DUAL_VERIFIER )
    message(STATUS "FC_PQ_REQUIRE_DUAL_VERIFIER=ON: attempting AWS-LC backend for dual verification")
    # Try to find AWS-LC (aws-lc headers and libraries)
    find_path( AWSLC_INCLUDE_DIR aws_lc/crypto/evp.h
      PATHS /usr/include /usr/local/include /opt/aws-lc/include
      ENV AWSLC_ROOT_DIR
    )
    find_library( AWSLC_CRYPTO_LIBRARY crypto
      PATHS /usr/lib /usr/local/lib /opt/aws-lc/lib
      ENV AWSLC_ROOT_DIR
    )
    if( AWSLC_INCLUDE_DIR AND AWSLC_CRYPTO_LIBRARY )
      message(STATUS "AWS-LC found for dual verification (include: ${AWSLC_INCLUDE_DIR}, lib: ${AWSLC_CRYPTO_LIBRARY})")
      list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_AWSLC )
      list( APPEND FC_INCLUDE_DIRS ${AWSLC_INCLUDE_DIR} )
      list( APPEND FC_LIBRARIES ${AWSLC_CRYPTO_LIBRARY} )
    else()
      message(FATAL_ERROR "FC_PQ_REQUIRE_DUAL_VERIFIER=ON but neither liboqs 0.17.0 nor AWS-LC found. Install liboqs 0.17.0 or AWS-LC, or set OQS_ROOT_DIR / AWSLC_ROOT_DIR.")
    endif()
  else()
    message(STATUS "Dual verification not requested (FC_PQ_REQUIRE_DUAL_VERIFIER=OFF); using OpenSSL primary backend only")
  endif()
elseif( FC_PQ_IMPL STREQUAL "aws-lc" )
  find_package(AWSLC REQUIRED)
  message(STATUS "AWS-LC backend selected")
  list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_AWSLC )
elseif( FC_PQ_IMPL STREQUAL "liboqs" )
  if(DEFINED OQS_ROOT_DIR AND NOT OQS_ROOT_DIR STREQUAL "")
    find_path( OQS_INCLUDE_DIR oqs/oqsconfig.h PATHS ${OQS_ROOT_DIR}/include )
    find_library( OQS_LIBRARY oqs PATHS ${OQS_ROOT_DIR}/lib )
    if( OQS_INCLUDE_DIR AND OQS_LIBRARY )
      message(STATUS "liboqs backend selected (found at ${OQS_ROOT_DIR})")
      list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_LIBOQS )
    else()
      message(FATAL_ERROR "OQS_ROOT_DIR set to '${OQS_ROOT_DIR}' but liboqs not found there")
    endif()
  else()
    find_package(oqs REQUIRED)
    message(STATUS "liboqs backend selected (system)")
    list( APPEND FC_PQ_PUBLIC_DEFINES FC_PQ_BACKEND_LIBOQS )
  endif()
else()
  MESSAGE( FATAL_ERROR "Unknown FC_PQ_IMPL: ${FC_PQ_IMPL}" )
endif()

target_include_directories(fc
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${Boost_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
    "vendor/diff-match-patch-cpp-stl"
    ${CMAKE_CURRENT_SOURCE_DIR}/vendor/websocketpp

  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/vendor/secp256k1-zkp
    ${CMAKE_CURRENT_SOURCE_DIR}/vendor/argon2/include
    ${CMAKE_CURRENT_SOURCE_DIR}/vendor/argon2/src
  )

# Add liboqs include path when using liboqs backend or for dual verification
if( (FC_PQ_IMPL STREQUAL "liboqs" OR FC_PQ_REQUIRE_DUAL_VERIFIER) AND OQS_INCLUDE_DIR )
  target_include_directories(fc PRIVATE ${OQS_INCLUDE_DIR})
endif()

# Add AWS-LC include path for dual verification
if( FC_PQ_REQUIRE_DUAL_VERIFIER AND AWSLC_INCLUDE_DIR )
  target_include_directories(fc PRIVATE ${AWSLC_INCLUDE_DIR})
endif()

# The FC_PQ_* macros above decide the layout of classes declared in fc's public
# headers, so they belong to fc's public interface. Anything that links fc
# (graphene_protocol, graphene_db, graphene_chain, graphene_net, the test
# binaries and the programs) then compiles the same definitions and builds
# objects of the same size that fc constructs and destroys.
target_compile_definitions(fc PUBLIC ${FC_PQ_PUBLIC_DEFINES})

IF(NOT WIN32)
  set(LINK_USR_LOCAL_LIB -L/usr/local/lib)
ENDIF()
target_link_libraries( fc PUBLIC ${LINK_USR_LOCAL_LIB}  ${OPENSSL_LIBRARIES} ${ZLIB_LIBRARIES} ${Boost_LIBRARIES}
                                 ${PLATFORM_SPECIFIC_LIBS} ${RPCRT4} ${CMAKE_DL_LIBS} ${rt_library}
                                 ${editline_libraries} secp256k1 ${CMAKE_REQUIRED_LIBRARIES} )

# Link liboqs when using liboqs backend or for dual verification
if( (FC_PQ_IMPL STREQUAL "liboqs" OR FC_PQ_REQUIRE_DUAL_VERIFIER) AND OQS_LIBRARY )
  target_link_libraries( fc PRIVATE ${OQS_LIBRARY} )
endif()

# Link AWS-LC when dual verification is required and AWS-LC is found
if( FC_PQ_REQUIRE_DUAL_VERIFIER AND AWSLC_CRYPTO_LIBRARY )
  target_link_libraries( fc PRIVATE ${AWSLC_CRYPTO_LIBRARY} )
endif()

if(WIN32 AND MSVC)
    set_source_files_properties( src/network/http/websocket.cpp PROPERTIES COMPILE_FLAGS "/bigobj" )
elseif(WIN32 AND MINGW)
    set_source_files_properties( src/network/http/websocket.cpp PROPERTIES LINK_FLAGS "-mbig-obj" )
endif()


IF(Boost_UNIT_TEST_FRAMEWORK_LIBRARY MATCHES "\\.(so|dll)$")
IF(MSVC)
add_definitions(/DBOOST_TEST_DYN_LINK)
ELSE(MSVC)
add_definitions(-DBOOST_TEST_DYN_LINK)
ENDIF(MSVC)
ENDIF()

include_directories( vendor/websocketpp )

add_subdirectory(tests)

if(MSVC)
   # add addtional import library on windows platform
   target_link_libraries( fc PUBLIC crypt32.lib)

   #Variable will hold list of .pdb files generated for libraries the 'fc' module is linked to
   set(INTERFACE_LINK_PDB_RELEASE)

   set(SHARED_LIBRARIES_RELEASE)
   foreach(boost_import_lib ${Boost_LIBRARIES_RELEASE})
      get_filename_component(import_lib_name_root ${boost_import_lib} NAME_WE)
      get_filename_component(import_lib_path ${boost_import_lib} PATH)
      set(boost_dll "${import_lib_path}/${import_lib_name_root}${CMAKE_SHARED_LIBRARY_SUFFIX}")
      set(boost_lib_pdb "${import_lib_name_root}.pdb")

      FILE(GLOB_RECURSE boost_pdb_paths "${import_lib_path}/../../bin.v2/*/${boost_lib_pdb}")

      foreach(p ${boost_pdb_paths})
        if(p MATCHES ".*/address-model-${platformBitness}/")
          GP_APPEND_UNIQUE(INTERFACE_LINK_PDB_RELEASE ${p})
        endif()
      endforeach()

      if(EXISTS "${boost_dll}")
        set(SHARED_LIBRARIES_RELEASE ${SHARED_LIBRARIES_RELEASE} "${boost_dll}")
      endif()

   endforeach()

   set(INTERFACE_LINK_PDB_DEBUG)
   set(SHARED_LIBRARIES_DEBUG)
   foreach(boost_import_lib ${Boost_LIBRARIES_DEBUG})
      get_filename_component(import_lib_name_root ${boost_import_lib} NAME_WE)
      get_filename_component(import_lib_path ${boost_import_lib} PATH)
      set(boost_dll "${import_lib_path}/${import_lib_name_root}${CMAKE_SHARED_LIBRARY_SUFFIX}")
      set(boost_lib_pdb "${import_lib_name_root}.pdb")

      FILE(GLOB_RECURSE boost_pdb_paths "${import_lib_path}/../../bin.v2/*/${boost_lib_pdb}")

      foreach(p ${boost_pdb_paths})
        if(p MATCHES ".*/address-model-${platformBitness}/")
          GP_APPEND_UNIQUE(INTERFACE_LINK_PDB_DEBUG ${p})
        endif()
      endforeach()
      if(EXISTS "${boost_dll}")
        set(SHARED_LIBRARIES_DEBUG ${SHARED_LIBRARIES_DEBUG} "${boost_dll}")
      endif()
   endforeach()

   # message(STATUS "openssl_libraries=${OPENSSL_LIBRARIES}")
   foreach(lib ${OPENSSL_LIBRARIES})
      get_filename_component(lib_name ${lib} NAME_WE)
      if (${lib_name} STREQUAL "libeay32")
         get_filename_component(lib_dir ${lib} DIRECTORY)
         get_filename_component(openssl_dir "${lib_dir}/.." REALPATH)
         set( eaydll "${openssl_dir}/bin/${lib_name}${CMAKE_SHARED_LIBRARY_SUFFIX}")
         set(eay_pdb "${openssl_dir}/bin/${lib_name}.pdb")
         message(STATUS "eay=${eaydll}")
         if(EXISTS ${eay_pdb})
           GP_APPEND_UNIQUE(INTERFACE_LINK_PDB_RELEASE ${eay_pdb})
           GP_APPEND_UNIQUE(INTERFACE_LINK_PDB_DEBUG ${eay_pdb})
         endif()

         set(SHARED_LIBRARIES_DEBUG   ${SHARED_LIBRARIES_DEBUG}   "${eaydll}")
         set(SHARED_LIBRARIES_RELEASE ${SHARED_LIBRARIES_RELEASE} "${eaydll}")
      endif()
   endforeach()

   set_property(TARGET fc PROPERTY INTERFACE_LINK_PDB_RELEASE ${INTERFACE_LINK_PDB_RELEASE})
   set_property(TARGET fc PROPERTY INTERFACE_LINK_PDB_DEBUG ${INTERFACE_LINK_PDB_DEBUG})
   set_property(TARGET fc PROPERTY SHARED_LIBRARIES_DEBUG ${SHARED_LIBRARIES_DEBUG})
   set_property(TARGET fc PROPERTY SHARED_LIBRARIES_RELEASE ${SHARED_LIBRARIES_RELEASE})

endif(MSVC)

INCLUDE(CheckLibcxxAtomic)

MESSAGE(STATUS "Finished fc module configuration...")
