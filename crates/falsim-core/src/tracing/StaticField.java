// Read a static field from a stopped HotSpot VM without executing guest code.
import sun.jvm.hotspot.HotSpotAgent;
import sun.jvm.hotspot.oops.*;
import sun.jvm.hotspot.utilities.SystemDictionaryHelper;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

class StaticField {
    public static void main(String[] args) throws Exception {
        HotSpotAgent agent = new HotSpotAgent();
        agent.attach(args[0], args[1]);
        try {
            String expr = args[2];
            int dot = expr.lastIndexOf('.');
            InstanceKlass klass = SystemDictionaryHelper.findInstanceKlass(expr.substring(0, dot));
            if (klass != null) {
                for (Field field : klass.getStaticFields()) {
                    if (field.getID().getName().equals(expr.substring(dot + 1))) {
                        // Each primitive field type has its own getValue return type.
                        Object value = field.getClass().getMethod("getValue", Oop.class)
                            .invoke(field, klass.getJavaMirror());
                        String text = String.valueOf(value instanceof Oop oop ? oop.getHandle() : value);
                        if (value instanceof Character c && Character.isSurrogate(c)) {
                            text = String.format("\\u%04X", (int) c);
                        }
                        System.out.println("FALSIM_FIELD=" + Base64.getEncoder()
                            .encodeToString(text.getBytes(StandardCharsets.UTF_8)));
                        return;
                    }
                }
            }
            throw new IllegalArgumentException("Missing static field " + expr);
        } finally {
            agent.detach();
        }
    }
}
