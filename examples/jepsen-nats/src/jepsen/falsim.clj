(ns jepsen.falsim
  "Apply Jepsen faults from the control JVM over the simulated switch."
  (:require [cheshire.core :as json]
            [clojure.tools.logging :refer [info warn]]
            [jepsen [db :as db]
                    [generator :as gen]
                    [nemesis :as nemesis]]
            [jepsen.net.proto :as net.proto])
  (:import (java.net URI)
           (java.net.http HttpClient
                          HttpClient$Version
                          HttpRequest
                          HttpRequest$BodyPublishers
                          HttpResponse$BodyHandlers)
           (java.time Duration)))

(def ^:private control-base "http://falsim")

(def ^:private http-client
  (.. (HttpClient/newBuilder)
      (version HttpClient$Version/HTTP_1_1)
      (connectTimeout (Duration/ofSeconds 10))
      (build)))

(defn- control! [op data]
  (let [req (.. (HttpRequest/newBuilder (URI/create (str control-base "/sim/" op)))
                (timeout (Duration/ofSeconds 30))
                (header "Content-Type" "application/json")
                (POST (HttpRequest$BodyPublishers/ofString (json/generate-string data)))
                (build))
        resp (.send http-client req (HttpResponse$BodyHandlers/ofString))]
    (when-not (= 200 (.statusCode resp))
      (throw (ex-info (.body resp) {:op op :request data})))
    (json/parse-string (.body resp) true)))

(defn report! [data] (control! "report" {:data data}))

(defn report-disks! [nodes]
  (report! {:disks (into {} (for [n nodes]
                              [(str n) (:stats (control! "disk-stats" {:node (str n)}))]))}))

(defn- drop-link! [a b]
  (control! "partition" {:a [a] :b [b] :symmetric false}))

(defn fault! [{:keys [op src dst blocked node nodes mean_ms jitter_ms drop_ppm] :as cmd}]
  (let [status (control! "status" {})
        state (first (filter #(= node (:name %)) (:nodes status)))
        {:keys [crashed paused]} state
        skip? (case op
                "restart" (not crashed)
                "crash" crashed
                "pause" (or crashed paused)
                "resume" (not paused)
                ("step_clock" "set_clock_drift") crashed
                "shape" true
                false)]
    (when-not skip?
      (case op
        "drop" (drop-link! src dst)
        "asymmetric_partition" (doseq [[a b] blocked] (drop-link! a b))
        "heal" (do (control! "heal" {}) (control! "unclog" {}))
        ("slow" "flaky" "fast")
        (doseq [a nodes b nodes :when (neg? (compare a b))]
          (control! "set-link"
                    (merge {:from a :to b :bidirectional true}
                           (case op
                             "slow" {:latency_ms mean_ms :jitter_ms jitter_ms}
                             "flaky" {:drop_ppm drop_ppm}
                             "fast" {:latency_ms 1 :jitter_ms 0 :drop_ppm 0}))))
        (control! op (dissoc cmd :op)))
      (report! (assoc cmd :at_ms (/ (:cluster_ns status) 1.0e6))))
    (str (if skip? "noop:" "ok:") op)))

(defn grudge->blocked
  "Convert a Jepsen grudge `{dst [src1 src2 ...]}` to directed `[src dst]`
  pairs for Falsim's `asymmetric_partition`."
  [grudge]
  (vec (for [[dst srcs] grudge
             src srcs]
         [(str src) (str dst)])))

(defrecord FalsimNet []
  net.proto/Net
  (drop! [this _test src dest]
    (fault! {:op "drop" :src (str src) :dst (str dest)}))

  (heal! [this _test]
    (fault! {:op "heal"}))

  (slow! [this test]
    (net.proto/slow! this test {:mean 50 :variance 10}))

  (slow! [this test opts]
    (fault! {:op "slow"
             :nodes (mapv str (:nodes test))
             :mean_ms (long (:mean opts 50))
             :jitter_ms (long (:variance opts 10))}))

  (flaky! [this test]
    (fault! {:op "flaky"
             :nodes (mapv str (:nodes test))
             :drop_ppm 200000}))

  (fast! [this test]
    (fault! {:op "fast"
             :nodes (mapv str (:nodes test))}))

  (shape! [this _test nodes behavior]
    (fault! {:op "shape"
             :nodes (mapv str nodes)
             :behavior behavior}))

  net.proto/PartitionAll
  (drop-all! [this _test grudge]
    (let [blocked (grudge->blocked grudge)]
      (if (seq blocked)
        (fault! {:op "asymmetric_partition" :blocked blocked})
        (fault! {:op "heal"})))))

(defn net
  "Return a Jepsen `Net` + `PartitionAll` backed by Falsim's L2 virtual switch."
  []
  (FalsimNet.))

(defrecord FalsimDB []
  db/DB
  (setup! [_ _test _node])
  (teardown! [_ _test _node])

  db/Process
  (start! [_ _test node]
    (fault! {:op "restart" :node (str node)})
    :started)

  (kill! [_ _test node]
    (fault! {:op "crash" :node (str node)})
    :killed)

  db/Pause
  (pause! [_ _test node]
    (fault! {:op "pause" :node (str node)})
    :paused)

  (resume! [_ _test node]
    (fault! {:op "resume" :node (str node)})
    :resumed))

(defn db
  "Return a Jepsen `DB` + `Process` + `Pause` backed by Falsim's hypervisor
  `crash`/`restart` and `pause`/`resume`."
  []
  (FalsimDB.))

(defn clock-nemesis
  "Jepsen nemesis that drives Falsim's hypervisor `step_clock` / `set_clock_drift`."
  []
  (reify
    nemesis/Nemesis
    (setup! [this _test] this)
    (invoke! [_ test op]
      (let [nodes (vec (or (:value op) (:nodes test)))]
        (case (:f op)
          :bump-clock
          (do (doseq [n nodes]
                (fault! {:op "step_clock" :node (str n) :delta_ms 5000}))
              (assoc op :value {:bumped nodes :delta_ms 5000}))

          :drift-clock
          (do (doseq [n nodes]
                (fault! {:op "set_clock_drift" :node (str n) :drift_ppm 50000}))
              (assoc op :value {:drifted nodes :drift_ppm 50000}))

          :reset-clock
          (do (doseq [n (:nodes test)]
                (fault! {:op "set_clock_drift" :node (str n) :drift_ppm 0}))
              (assoc op :value :reset)))))
    (teardown! [_ _test])

    nemesis/Reflection
    (fs [_] #{:bump-clock :drift-clock :reset-clock})))

(defn clock-package
  "A `jepsen.nemesis.combined`-compatible clock fault package using Falsim's
  hypervisor clock primitives."
  [{:keys [faults interval nodes]}]
  (let [needed? (contains? (set faults) :clock)]
    {:nemesis         (when needed? (clock-nemesis))
     :generator       (when needed?
                        (->> (gen/repeat
                               (fn [_ _]
                                 {:type  :info
                                  :f     :bump-clock
                                  :value [(rand-nth (vec nodes))]}))
                             (gen/stagger (or interval 5))))
     :final-generator (when needed?
                        [{:type :info :f :reset-clock :value nil}])
     :perf            #{{:name  "clock"
                         :fs    #{:bump-clock :drift-clock :reset-clock}
                         :color "#A0E0A0"}}}))
