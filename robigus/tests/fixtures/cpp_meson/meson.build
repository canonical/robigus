project('cpp_meson_demo', 'c', version : '0.4.2')

cc = meson.get_compiler('c')
zlib_dep = dependency('zlib', version : '>= 1.2.8', required : true)
threads_dep = dependency('threads')
math_lib = cc.find_library('m', has_headers : ['math.h'])
find_program('pkg-config', native : true)
