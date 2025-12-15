const express = require("express");
const cors = require("cors");
const app = express();
require("dotenv").config();
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

const port = process.env.PORT || 3000;
const crypto = require("crypto");

const admin = require("firebase-admin");

const serviceAccount = require("./etuitionbd-office-firebase-adminsdk.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

function generateTarckingId() {
  const prefix = "PRCL";
  const date = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const rendom = crypto.randomBytes(3).toString("hex").toUpperCase();

  return `${prefix}-${date}-${rendom}`;
}

//middleware
app.use(cors());
app.use(express.json());

const verifyFVToken = async (req, res, next) => {
  console.log("headers in the middleware", req.headers.authorization);
  const token = req.headers.authorization;

  if (!token) {
    return res.status(401).send({ massege: "unauthorized access" });
  }
  try {
    const idToken = token.split(" ")[1];
    const decoded = await admin.auth().verifyIdToken(idToken);
    console.log("decoded", decoded);
    req.decoded_email = decoded.email;
    next();
  } catch (err) {
    return res.status(401).send({ massege: "unauthorized access" });
  }
};

const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.n1ywsso.mongodb.net/?appName=Cluster0`;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();

    const db = client.db("etuitionbd_db");
    const userCollection = db.collection("users");
    const tuitionCollection = db.collection("tuitions");
    const paymentCollection = db.collection("payments");
    const tutorsCollection = db.collection("tutors");

    // user related apis
    app.get(
      "/users",
      //  verifyFVToken,
      async (req, res) => {
        const cursor = userCollection.find();
        const result = await cursor.toArray();
        res.send(result);
      }
    );
    app.post("/users", async (req, res) => {
      const user = req.body;
      user.role = "user";
      user.createdAt = new Date();
      const email = user.email;
      const userExists = await userCollection.findOne({ email });

      if (userExists) {
        return res.send({ message: "user exists" });
      }

      const result = await userCollection.insertOne(user);
      res.send(result);
    });

    app.patch("/users/:id", async (req, res) => {
      const id = req.params.id;
      const roleInfo = req.body;
      const query = { _id: new ObjectId(id) };
      const updatedDoc = {
        $set: {
          role: roleInfo.role,
        },
      };
      const result = await userCollection.updateOne(query, updatedDoc);
      res.send(result);
    });

    //tuitions api
    app.get("/tuitions", async (req, res) => {
      const query = {};
      const { email } = req.query;
      // /tuitions?email
      if (email) {
        query.senderEmail = email;
      }

      const options = { sort: { createdAt: -1 } };

      const cursor = tuitionCollection.find(query, options);
      const result = await cursor.toArray();
      res.send(result);
    });

    app.get("/tuitions/:id", async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };
      const result = await tuitionCollection.findOne(query);
      res.send(result);
    });

    app.post("/tuitions", async (req, res) => {
      const tuition = req.body;

      // tuition created time
      tuition.createdAt = new Date();

      const result = await tuitionCollection.insertOne(tuition);
      res.send(result);
    });

    app.delete("/tuitions/:id", async (req, res) => {
      const id = req.params.id;
      const query = { _id: new ObjectId(id) };

      const result = await tuitionCollection.deleteOne(query);
      res.send(result);
    });

    //******************************************/
    //payment related api
    app.post("/payment-checkout-session", async (req, res) => {
      const paymentInfo = req.body;
      const amount = parseInt(paymentInfo.cost) * 100;
      const session = await stripe.checkout.sessions.create({
        line_items: [
          {
            price_data: {
              currency: "USD",
              unit_amount: amount,
              product_data: {
                name: `Please pay for: ${paymentInfo.tuitionName}`,
              },
            },
            quantity: 1,
          },
        ],
        mode: "payment",
        metadata: {
          tuitionId: paymentInfo.tuitionId,
          tuitionName: paymentInfo.tuitionName,
        },
        customer_email: paymentInfo.senderEmail,
        success_url: `${process.env.SITE_DOMAIN}/dashboard/payment-success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.SITE_DOMAIN}/dashboard/payment-cancelled`,
      });
      console.log(session);
      res.send({ url: session.url });
      // res.redirect(303, session.url);
    });
    //old
    app.post("/create-checkout-session", async (req, res) => {
      const paymentInfo = req.body;
      const amount = parseInt(paymentInfo.cost) * 100;
      const session = await stripe.checkout.sessions.create({
        line_items: [
          {
            price_data: {
              currency: "USD",
              unit_amount: amount,
              product_data: {
                name: paymentInfo.tuitionName,
              },
            },
            quantity: 1,
          },
        ],
        customer_email: paymentInfo.senderEmail,
        mode: "payment",
        metadata: {
          tuitionId: paymentInfo.tuitionId,
          tuitionName: paymentInfo.tuitionName,
        },
        success_url: `${process.env.SITE_DOMAIN}/dashboard/payment-success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.SITE_DOMAIN}/dashboard/payment-cancelled`,
      });
      console.log(session);
      res.send({ url: session.url });
      // res.redirect(303, session.url);
    });

    app.patch(
      "/payment-success",
      //  verifyFVToken,
      async (req, res) => {
        const sessionId = req.query.session_id;
        const session = await stripe.checkout.sessions.retrieve(sessionId);

        // console.log("session reteieve", session);
        const transactionId = session.payment_intent;
        const query = { transactionId: transactionId };

        const paymentExist = await paymentCollection.findOne(query);
        console.log(paymentExist);
        if (paymentExist) {
          return res.send({
            message: "already exists",
            transactionId,
            trackingId: paymentExist.trackingId,
          });
        }

        const trackingId = generateTarckingId();

        if (session.payment_status === "paid") {
          const id = session.metadata.tuitionId;
          const query = { _id: new ObjectId(id) };
          const update = {
            $set: {
              paymentStatus: "paid",
              trackingId: trackingId,
            },
          };

          const result = await tuitionCollection.updateOne(query, update);

          const payment = {
            amount: session.amount_total / 100,
            currency: session.currency,
            customerEmail: session.customer_email,
            tuitionId: session.metadata.tuitionId,
            tuitionName: session.metadata.tuitionName,
            transactionId: session.payment_intent,
            paymentStatus: session.payment_status,
            paidAt: new Date(),
            trackingId: trackingId,
          };
          if (session.payment_status === "paid") {
            const resultPayment = await paymentCollection.insertOne(payment);
            res.send({
              success: true,
              modifyTuition: result,
              trackingId: trackingId,
              transactionId: session.payment_intent,
              paymentInfo: resultPayment,
            });
          }

          res.send(result);
        }

        res.send({ success: false });
      }
    );

    // payment get
    app.get(
      "/payments",
      // verifyFVToken,
      async (req, res) => {
        const email = req.query.email;
        const query = {};

        // console.log("headers:", req.headers);

        if (email) {
          query.customerEmail = email;

          // check email address
          // if (email !== req.decoded_email) {
          //   return res.status(403).send({ massege: "unauthorized access" });
          // }
          if (email) {
            query.customerEmail = email;
          }
        }
        const cursor = paymentCollection.find(query).sort({ paidAt: -1 });
        const result = await cursor.toArray();
        res.send(result);
      }
    );
    //******************************************/
    // tutors related apis
    app.get("/tutors", async (req, res) => {
      const query = {};
      if (req.query.status) {
        query.status = req.query.status;
      }
      const cursor = tutorsCollection.find(query);
      const result = await cursor.toArray();
      res.send(result);
    });
    app.post("/tutors", async (req, res) => {
      const tutor = req.body;
      tutor.status = "pending";
      // tutor created time
      tutor.createdAt = new Date();
      const result = await tutorsCollection.insertOne(tutor);
      res.send(result);
    });
    app.patch(
      "/tutors/:id",
      // verifyFVToken,
      async (req, res) => {
        const status = req.body.status;
        const id = req.params.id;
        const query = { _id: new ObjectId(id) };
        const updatedDoc = {
          $set: {
            status: status,
          },
        };

        const result = await tutorsCollection.updateOne(query, updatedDoc);

        if (status === "approved") {
          const email = req.body.email;
          const userQuery = { email };
          const updateUser = {
            $set: {
              role: "tutor",
            },
          };
          const userResult = await userCollection.updateOne(
            userQuery,
            updateUser
          );
        }

        res.send(result);
      }
    );
    //******************************************/
    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!"
    );
  } finally {
    // Ensures that the client will close when you finish/error
    // await client.close();
  }
}
run().catch(console.dir);

app.get("/", (req, res) => {
  res.send("Hello World!");
});

app.listen(port, () => {
  console.log(`Example app listening at http://localhost:${port}`);
});
