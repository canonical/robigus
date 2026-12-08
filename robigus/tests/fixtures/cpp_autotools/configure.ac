AC_PREREQ([2.69])
AC_INIT([cpp_autotools_demo], [2.1.0], [packaging@robigus.invalid])
AS_IF([test "x$enable_curl" != "xno"], [
    PKG_CHECK_MODULES([CURL], [libcurl >= 7.80.0 zlib])
])
AC_ARG_WITH([math], [AS_HELP_STRING([--with-math], [link libm])], [
    AC_CHECK_LIB([m], [cos])
])
AC_CHECK_HEADERS([curl/curl.h zlib.h])
AC_OUTPUT
